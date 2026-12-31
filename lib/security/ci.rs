//! Pure-Rust, zero-dependency Authenticode PE & UEFI Secure Boot verifier.
//!
//! Designed for kernel-mode untrusted-input parsing:
//! - `#![forbid(unsafe_code)]` (inherited from `nk-security`)
//! - Zero heap allocation in the verification path
//! - Totality-linted (no `unwrap`, `expect`, `panic`, unchecked indexing, or
//!   unchecked arithmetic)
//! - Supports Authenticode PE SHA-256 / SHA-384 / SHA-512 digests, canonical
//!   DER TLV parsing, PKCS#7 `SignedData` (including nested SHA-256 signatures
//!   `1.3.6.1.4.1.311.2.4.1`), X.509 v3 certificate chain validation,
//!   stack-only 2048/3072/4096-bit RSA-PKCS#1 v1.5 verification, and UEFI
//!   `EFI_SIGNATURE_LIST` (`db` / `dbx`) parsing and revocation checks.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

/// Maximum PE section headers accepted during Authenticode hashing.
const MAX_PE_SECTIONS: usize = 96;
/// Maximum DER nesting depth accepted by the strict TLV reader.
const MAX_DER_DEPTH: usize = 16;
/// Maximum certificates extracted from one PKCS#7 `SignedData` bag.
const MAX_BAG_CERTS: usize = 16;
/// Maximum signers inspected in one PKCS#7 `SignedData`.
const MAX_SIGNERS: usize = 4;
/// Maximum certificate chain depth from leaf to trust anchor.
const MAX_CHAIN_DEPTH: usize = 6;
/// Maximum recursion depth for nested Authenticode signatures.
const MAX_NESTED_DEPTH: usize = 2;
/// Maximum `WIN_CERTIFICATE` entries inspected in one PE certificate table.
const MAX_WIN_CERTS: usize = 8;
/// Maximum SignerInfo / nested signature evaluations per PE image.
const MAX_SIG_EVALS: usize = 16;
/// Maximum RSA modular exponentiations per PE image (caps worst-case CPU).
const MAX_RSA_OPS: usize = 32;
/// Maximum X.509 v3 extensions accepted in a single certificate (for RFC 5280 duplicate-OID checks).
const MAX_X509_EXTS: usize = 32;
/// Maximum limbs for RSA big-integer arithmetic (`64 * 64 = 4096` bits).
const RSA_MAX_LIMBS: usize = 64;
/// Minimum RSA modulus size in bytes (2048 bits).
const RSA_MIN_BYTES: usize = 256;
/// Maximum RSA modulus size in bytes (4096 bits).
const RSA_MAX_BYTES: usize = 512;

/// Cryptographic hash algorithms accepted by Code Integrity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    /// Byte length of this digest.
    #[inline]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// DER `DigestInfo` prefix (`SEQUENCE { AlgorithmIdentifier, OCTET STRING }`)
    /// preceding the raw digest bytes in RSASSA-PKCS1-v1_5 (RFC 8017 §9.2).
    const fn pkcs1_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }

    fn from_digest_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_SHA256 {
            Some(Self::Sha256)
        } else if oid == OID_SHA384 {
            Some(Self::Sha384)
        } else if oid == OID_SHA512 {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    fn from_rsa_sig_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_SHA256_WITH_RSA {
            Some(Self::Sha256)
        } else if oid == OID_SHA384_WITH_RSA {
            Some(Self::Sha384)
        } else if oid == OID_SHA512_WITH_RSA {
            Some(Self::Sha512)
        } else {
            None
        }
    }
}

/// Fixed-capacity cryptographic digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digest {
    alg: HashAlg,
    buf: [u8; 64],
    len: usize,
}

impl Digest {
    /// Hash algorithm that produced this digest.
    #[cfg(test)]
    #[inline]
    pub const fn alg(&self) -> HashAlg {
        self.alg
    }

    /// Digest bytes (`32`, `48`, or `64` bytes).
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Extract a 32-byte SHA-256 digest if `self.alg() == HashAlg::Sha256`.
    #[inline]
    pub fn as_sha256(&self) -> Option<[u8; 32]> {
        if self.alg != HashAlg::Sha256 || self.len != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(self.buf.get(..32)?);
        Some(out)
    }
}

/// Policy controlling Code Integrity and UEFI Secure Boot verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiPolicy {
    /// Kernel-mode driver enforcement (Windows KMCS semantics):
    /// - Leaf MUST carry Windows System Component (`1.3.6.1.4.1.311.10.3.6`)
    ///   or WHQL (`1.3.6.1.4.1.311.10.3.5`) EKU (`id-kp-codeSigning` alone is
    ///   rejected so user-mode Microsoft products cannot load as ring-0 drivers).
    /// - Chains ONLY to `store.builtin_roots` (UEFI `db` anchors, pinned leaves,
    ///   and image hashes are NOT trusted for ring-0 kernel drivers).
    /// - Checks image-hash revocations in `store.uefi_dbx`, but does NOT apply
    ///   UEFI `dbx` X.509 / TBS certificate revocations to kernel driver chains
    ///   (so KB5025885 BlackLotus PCA 2011 `dbx` entries do not brick Windows
    ///   inbox drivers).
    Strict,
    /// UEFI Secure Boot image verification (UEFI Spec §32.5, used by `nkload`
    /// to verify `\NK\nkkrnl.exe` when `SecureBoot == 1`):
    /// - Accepts `id-kp-codeSigning`, Windows System Component, or WHQL EKU.
    /// - Trusts UEFI `db` X.509 anchors, exact-DER pinned leaves, and `db`
    ///   image hashes (plus `store.builtin_roots` if supplied).
    /// - Enforces full UEFI `dbx` image-hash and X.509 / X.509 TBS certificate
    ///   revocations across every certificate in the chain.
    UefiSecureBoot,
    /// Kernel driver test-signing mode (only permitted when UEFI Secure Boot
    /// is disabled):
    /// - Enforces Authenticode PE hash integrity, RSA cryptographic validity,
    ///   and `store.uefi_dbx` revocations, while permitting validly signed WDK
    ///   test/self-signed or `codeSigning`-only driver signatures.
    /// - Does NOT trust UEFI `db` anchors or `db` image hashes.
    TestSigning,
}

/// Trust anchors and UEFI Secure Boot signature databases consulted during
/// image verification.
#[derive(Debug, Clone, Copy)]
pub struct TrustStore<'a> {
    /// Built-in X.509 DER root certificates (e.g. Microsoft Root CA 2010).
    pub builtin_roots: &'a [&'a [u8]],
    /// Raw UEFI `EFI_SIGNATURE_LIST` stream from `EFI_IMAGE_SECURITY_DATABASE_GUID::db`.
    pub uefi_db: &'a [u8],
    /// Raw UEFI `EFI_SIGNATURE_LIST` stream from `EFI_IMAGE_SECURITY_DATABASE_GUID::dbx`.
    pub uefi_dbx: &'a [u8],
}

impl TrustStore<'static> {
    /// Default built-in Microsoft production root store with empty UEFI `db`/`dbx`.
    pub const fn builtin_microsoft() -> Self {
        Self {
            builtin_roots: &[crate::lib::security::ci_roots::MS_ROOT_CA_2010_DER],
            uefi_db: &[],
            uefi_dbx: &[],
        }
    }
}

/// Reason a PE image passed Code Integrity verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedBy {
    /// Embedded Authenticode PKCS#7 signature verified and chained to a built-in
    /// Microsoft root trust anchor.
    MicrosoftRoot,
    /// Embedded Authenticode PKCS#7 signature verified and chained to (or
    /// pinned in) a UEFI `db` X.509 certificate trust anchor.
    UefiDbAnchor,
    /// Image Authenticode digest explicitly allowlisted in UEFI `db`
    /// (`EFI_CERT_SHA256_GUID` / `SHA384` / `SHA512`) and not revoked in `dbx`.
    UefiDbHash,
    /// Embedded Authenticode signature cryptographically verified under
    /// [`CiPolicy::TestSigning`].
    TestSigned,
}

/// Successful Code Integrity verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verification {
    pub by: VerifiedBy,
    pub pe_sha256: [u8; 32],
    pub alg: HashAlg,
}

/// Code Integrity verification failure classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiError {
    MalformedPe,
    Unsigned,
    MalformedDer,
    MalformedPkcs7,
    MalformedX509,
    MalformedSignatureList,
    UnsupportedAlgorithm,
    DigestMismatch,
    SignatureInvalid,
    UntrustedChain,
    Revoked,
    KeyTooSmall,
    ChainTooDeep,
    BudgetExceeded,
}

// =========================================================================
// OIDs and UEFI GUIDs
// =========================================================================

// Hash algorithm OIDs (DER value bytes, without 0x06 tag/len).
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

// RSA key & signature OIDs.
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];

// PKCS#7 / Authenticode OIDs.
/// `1.2.840.113549.1.7.2` (`signedData`).
const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
/// `1.3.6.1.4.1.311.2.1.4` (`SPC_INDIRECT_DATA_OBJID`).
const OID_SPC_INDIRECT_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
/// `1.3.6.1.4.1.311.2.1.15` (`SPC_PE_IMAGE_DATAOBJ`).
const OID_SPC_PE_IMAGE_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f];
/// `1.2.840.113549.1.9.3` (`contentType`).
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
/// `1.2.840.113549.1.9.4` (`messageDigest`).
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
/// `1.3.6.1.4.1.311.2.4.1` (`SPC_NESTED_SIGNATURE_OBJID`).
const OID_SPC_NESTED_SIGNATURE: &[u8] =
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];

// X.509 v3 extension & EKU OIDs.
/// `2.5.29.15` (`keyUsage`).
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// `2.5.29.19` (`basicConstraints`).
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// `2.5.29.37` (`extKeyUsage`).
const OID_EXT_EKU: &[u8] = &[0x55, 0x1d, 0x25];
/// `1.3.6.1.5.5.7.3.3` (`id-kp-codeSigning`).
const OID_EKU_CODE_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
/// `1.3.6.1.4.1.311.10.3.6` (`szOID_NT5_CRYPTO` / Windows System Component Verification).
const OID_EKU_WINDOWS_SYSTEM: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x06];
/// `1.3.6.1.4.1.311.10.3.5` (`szOID_WHQL_CRYPTO` / WHQL).
const OID_EKU_WHQL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x05];

// UEFI Signature Database GUIDs (mixed-endian wire representation).
/// `EFI_CERT_SHA256_GUID` = `{c1c41626-504c-4092-aca9-41f936934328}`.
pub const EFI_CERT_SHA256_GUID: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];
/// `EFI_CERT_SHA384_GUID` = `{ff3e5307-9fd0-48c9-85f1-8ad56c701e01}`.
pub const EFI_CERT_SHA384_GUID: [u8; 16] = [
    0x07, 0x53, 0x3e, 0xff, 0xd0, 0x9f, 0xc9, 0x48, 0x85, 0xf1, 0x8a, 0xd5, 0x6c, 0x70, 0x1e, 0x01,
];
/// `EFI_CERT_SHA512_GUID` = `{093e0fae-a6c4-4f50-9f1b-d41e2b89c19a}`.
pub const EFI_CERT_SHA512_GUID: [u8; 16] = [
    0xae, 0x0f, 0x3e, 0x09, 0xc4, 0xa6, 0x50, 0x4f, 0x9f, 0x1b, 0xd4, 0x1e, 0x2b, 0x89, 0xc1, 0x9a,
];
/// `EFI_CERT_X509_GUID` = `{a5c059a1-94e4-4aa7-87b5-ab155c2bf072}`.
pub const EFI_CERT_X509_GUID: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
/// `EFI_CERT_X509_SHA256_GUID` = `{3bd2a492-96c0-4079-b420-fcf98ef103ed}`.
pub const EFI_CERT_X509_SHA256_GUID: [u8; 16] = [
    0x92, 0xa4, 0xd2, 0x3b, 0xc0, 0x96, 0x79, 0x40, 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed,
];
/// `EFI_CERT_X509_SHA384_GUID` = `{7076876e-80c2-4ee6-aad2-28b349a6865b}`.
pub const EFI_CERT_X509_SHA384_GUID: [u8; 16] = [
    0x6e, 0x87, 0x76, 0x70, 0xc2, 0x80, 0xe6, 0x4e, 0xaa, 0xd2, 0x28, 0xb3, 0x49, 0xa6, 0x86, 0x5b,
];
/// `EFI_CERT_X509_SHA512_GUID` = `{446dbf63-2502-4cda-bcfa-2465d2b0fe9d}`.
pub const EFI_CERT_X509_SHA512_GUID: [u8; 16] = [
    0x63, 0xbf, 0x6d, 0x44, 0x02, 0x25, 0xda, 0x4c, 0xbc, 0xfa, 0x24, 0x65, 0xd2, 0xb0, 0xfe, 0x9d,
];

// =========================================================================
// Constant-time equality helper
// =========================================================================

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// =========================================================================
// Streaming SHA-256 / SHA-384 / SHA-512 (FIPS 180-4, zero-alloc, totality-safe)
// =========================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming SHA-256 hasher (FIPS 180-4).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Sha256 {
    /// Initialize a fresh SHA-256 context.
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (dst, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*chunk);
        }
        let mut t = 16usize;
        while t < 64 {
            let w15 = w.get(t.wrapping_sub(15)).copied().unwrap_or(0);
            let w2 = w.get(t.wrapping_sub(2)).copied().unwrap_or(0);
            let w16 = w.get(t.wrapping_sub(16)).copied().unwrap_or(0);
            let w7 = w.get(t.wrapping_sub(7)).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(t) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
            t = t.wrapping_add(1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&wt, &kt) in w.iter().zip(SHA256_K.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(kt)
                .wrapping_add(wt);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    /// Feed `data` into the SHA-256 context.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.block_len > 0 {
            let need = 64usize.saturating_sub(self.block_len);
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.block
                    .get_mut(self.block_len..self.block_len.wrapping_add(take)),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.block_len = self.block_len.wrapping_add(take);
            data = data.get(take..).unwrap_or(&[]);
            if self.block_len == 64 {
                Self::compress(&mut self.state, &self.block);
                self.block_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for chunk in chunks {
            Self::compress(&mut self.state, chunk);
        }
        if !rem.is_empty() {
            if let Some(dst) = self.block.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.block_len = rem.len();
        }
    }

    /// Finalize and return the 32-byte SHA-256 digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_len.wrapping_mul(8);
        if let Some(slot) = self.block.get_mut(self.block_len) {
            *slot = 0x80;
        }
        let pos = self.block_len.wrapping_add(1);
        if let Some(tail) = self.block.get_mut(pos..) {
            tail.fill(0);
        }
        if pos > 56 {
            Self::compress(&mut self.state, &self.block);
            self.block.fill(0);
        }
        if let Some(len_slot) = self.block.get_mut(56..64) {
            len_slot.copy_from_slice(&bits.to_be_bytes());
        }
        Self::compress(&mut self.state, &self.block);
        let mut out = [0u8; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Streaming SHA-384 / SHA-512 hasher (FIPS 180-4).
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    block: [u8; 128],
    block_len: usize,
    total_len: u128,
}

impl Sha512 {
    /// Initialize a SHA-512 context.
    pub const fn new_512() -> Self {
        Self {
            state: [
                0x6a09e667f3bcc908,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            ],
            block: [0u8; 128],
            block_len: 0,
            total_len: 0,
        }
    }

    /// Initialize a SHA-384 context (FIPS 180-4 §5.3.4 IV).
    pub const fn new_384() -> Self {
        Self {
            state: [
                0xcbbb9d5dc1059ed8,
                0x629a292a367cd507,
                0x9159015a3070dd17,
                0x152fecd8f70e5939,
                0x67332667ffc00b31,
                0x8eb44a8768581511,
                0xdb0c2e0d64f98fa7,
                0x47b5481dbefa4fa4,
            ],
            block: [0u8; 128],
            block_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for (dst, chunk) in w.iter_mut().zip(block.as_chunks::<8>().0) {
            *dst = u64::from_be_bytes(*chunk);
        }
        let mut t = 16usize;
        while t < 80 {
            let w15 = w.get(t.wrapping_sub(15)).copied().unwrap_or(0);
            let w2 = w.get(t.wrapping_sub(2)).copied().unwrap_or(0);
            let w16 = w.get(t.wrapping_sub(16)).copied().unwrap_or(0);
            let w7 = w.get(t.wrapping_sub(7)).copied().unwrap_or(0);
            let s0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ (w15 >> 7);
            let s1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ (w2 >> 6);
            if let Some(slot) = w.get_mut(t) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
            t = t.wrapping_add(1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&wt, &kt) in w.iter().zip(SHA512_K.iter()) {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(kt)
                .wrapping_add(wt);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    /// Feed `data` into the SHA-384 / SHA-512 context.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        if self.block_len > 0 {
            let need = 128usize.saturating_sub(self.block_len);
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.block
                    .get_mut(self.block_len..self.block_len.wrapping_add(take)),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.block_len = self.block_len.wrapping_add(take);
            data = data.get(take..).unwrap_or(&[]);
            if self.block_len == 128 {
                Self::compress(&mut self.state, &self.block);
                self.block_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<128>();
        for chunk in chunks {
            Self::compress(&mut self.state, chunk);
        }
        if !rem.is_empty() {
            if let Some(dst) = self.block.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.block_len = rem.len();
        }
    }

    fn finish_state(mut self) -> [u64; 8] {
        let bits = self.total_len.wrapping_mul(8);
        if let Some(slot) = self.block.get_mut(self.block_len) {
            *slot = 0x80;
        }
        let pos = self.block_len.wrapping_add(1);
        if let Some(tail) = self.block.get_mut(pos..) {
            tail.fill(0);
        }
        if pos > 112 {
            Self::compress(&mut self.state, &self.block);
            self.block.fill(0);
        }
        if let Some(len_slot) = self.block.get_mut(112..128) {
            len_slot.copy_from_slice(&bits.to_be_bytes());
        }
        Self::compress(&mut self.state, &self.block);
        self.state
    }

    /// Finalize a SHA-512 context into 64 bytes.
    pub fn finalize_512(self) -> [u8; 64] {
        let state = self.finish_state();
        let mut out = [0u8; 64];
        for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
            *chunk = word.to_be_bytes();
        }
        out
    }

    /// Finalize a SHA-384 context into 48 bytes.
    pub fn finalize_384(self) -> [u8; 48] {
        let state = self.finish_state();
        let mut out = [0u8; 48];
        for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
            *chunk = word.to_be_bytes();
        }
        out
    }
}

/// Polymorphic streaming hasher across SHA-256 / SHA-384 / SHA-512.
enum Hasher {
    Sha256(Sha256),
    Sha384(Sha512),
    Sha512(Sha512),
}

impl Hasher {
    const fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => Self::Sha256(Sha256::new()),
            HashAlg::Sha384 => Self::Sha384(Sha512::new_384()),
            HashAlg::Sha512 => Self::Sha512(Sha512::new_512()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) | Self::Sha512(h) => h.update(data),
        }
    }

    fn finalize(self) -> Digest {
        let mut buf = [0u8; 64];
        match self {
            Self::Sha256(h) => {
                let d = h.finalize();
                if let Some(dst) = buf.get_mut(..32) {
                    dst.copy_from_slice(&d);
                }
                Digest {
                    alg: HashAlg::Sha256,
                    buf,
                    len: 32,
                }
            }
            Self::Sha384(h) => {
                let d = h.finalize_384();
                if let Some(dst) = buf.get_mut(..48) {
                    dst.copy_from_slice(&d);
                }
                Digest {
                    alg: HashAlg::Sha384,
                    buf,
                    len: 48,
                }
            }
            Self::Sha512(h) => {
                let d = h.finalize_512();
                buf.copy_from_slice(&d);
                Digest {
                    alg: HashAlg::Sha512,
                    buf,
                    len: 64,
                }
            }
        }
    }
}

fn hash_one(alg: HashAlg, data: &[u8]) -> Digest {
    let mut h = Hasher::new(alg);
    h.update(data);
    h.finalize()
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

fn sha384_bytes(data: &[u8]) -> [u8; 48] {
    let mut h = Sha512::new_384();
    h.update(data);
    h.finalize_384()
}

fn sha512_bytes(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new_512();
    h.update(data);
    h.finalize_512()
}

// =========================================================================
// Authenticode PE Digest (Microsoft PE Authenticode Specification)
// =========================================================================

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = bytes.get(off..end)?;
    Some(u16::from_le_bytes([*s.first()?, *s.get(1)?]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = bytes.get(off..end)?;
    Some(u32::from_le_bytes([
        *s.first()?,
        *s.get(1)?,
        *s.get(2)?,
        *s.get(3)?,
    ]))
}

/// Compute the Authenticode PE image digest under `alg` and return the raw
/// Certificate Table slice (if present).
///
/// Follows the Microsoft *Windows Authenticode Portable Executable Signature
/// Format* specification: omits `OptionalHeader.CheckSum` (4 bytes), the
/// Security Data Directory entry (8 bytes), and the Certificate Table itself,
/// hashing PE headers, non-empty sections in ascending `PointerToRawData`
/// order, and any trailing extra data between the last section and the
/// Certificate Table.
pub fn pe_authenticode_digest(
    image: &[u8],
    alg: HashAlg,
) -> Result<(Digest, Option<&[u8]>), CiError> {
    if image.get(..2) != Some(b"MZ".as_slice()) {
        return Err(CiError::MalformedPe);
    }
    let e_lfanew = usize::try_from(read_u32_le(image, 0x3c).ok_or(CiError::MalformedPe)?)
        .map_err(|_| CiError::MalformedPe)?;
    let pe_sig_end = e_lfanew.checked_add(4).ok_or(CiError::MalformedPe)?;
    if image.get(e_lfanew..pe_sig_end) != Some(b"PE\0\0".as_slice()) {
        return Err(CiError::MalformedPe);
    }

    let coff_off = pe_sig_end;
    let num_sections = usize::from(
        read_u16_le(image, coff_off.checked_add(2).ok_or(CiError::MalformedPe)?)
            .ok_or(CiError::MalformedPe)?,
    );
    let opt_size = usize::from(
        read_u16_le(image, coff_off.checked_add(16).ok_or(CiError::MalformedPe)?)
            .ok_or(CiError::MalformedPe)?,
    );
    if num_sections > MAX_PE_SECTIONS {
        return Err(CiError::MalformedPe);
    }

    let opt_off = coff_off.checked_add(20).ok_or(CiError::MalformedPe)?;
    let sections_off = opt_off.checked_add(opt_size).ok_or(CiError::MalformedPe)?;
    if sections_off > image.len() {
        return Err(CiError::MalformedPe);
    }

    let magic = read_u16_le(image, opt_off).ok_or(CiError::MalformedPe)?;
    let (num_rva_rel, dd_rel): (usize, usize) = match magic {
        0x10b => (92, 96),   // PE32
        0x20b => (108, 112), // PE32+
        _ => return Err(CiError::MalformedPe),
    };
    if opt_size < dd_rel {
        return Err(CiError::MalformedPe);
    }

    let size_of_headers = usize::try_from(
        read_u32_le(image, opt_off.checked_add(60).ok_or(CiError::MalformedPe)?)
            .ok_or(CiError::MalformedPe)?,
    )
    .map_err(|_| CiError::MalformedPe)?;
    let checksum_off = opt_off.checked_add(64).ok_or(CiError::MalformedPe)?;
    let checksum_end = checksum_off.checked_add(4).ok_or(CiError::MalformedPe)?;
    let num_rva_and_sizes = read_u32_le(
        image,
        opt_off
            .checked_add(num_rva_rel)
            .ok_or(CiError::MalformedPe)?,
    )
    .ok_or(CiError::MalformedPe)?;

    let sec_table_bytes = num_sections.checked_mul(40).ok_or(CiError::MalformedPe)?;
    let sec_table_end = sections_off
        .checked_add(sec_table_bytes)
        .ok_or(CiError::MalformedPe)?;
    if size_of_headers < sec_table_end || size_of_headers > image.len() {
        return Err(CiError::MalformedPe);
    }
    if checksum_end > size_of_headers {
        return Err(CiError::MalformedPe);
    }

    // Security Data Directory is entry index 4 (offset dd_rel + 32).
    let (has_sec_dir, sec_dir_off, cert_off, cert_size) = if num_rva_and_sizes > 4 {
        let dd_off = opt_off.checked_add(dd_rel).ok_or(CiError::MalformedPe)?;
        let s_off = dd_off.checked_add(32).ok_or(CiError::MalformedPe)?;
        let s_end = s_off.checked_add(8).ok_or(CiError::MalformedPe)?;
        if s_end > sections_off || s_end > size_of_headers {
            return Err(CiError::MalformedPe);
        }
        let c_off = usize::try_from(read_u32_le(image, s_off).ok_or(CiError::MalformedPe)?)
            .map_err(|_| CiError::MalformedPe)?;
        let c_sz = usize::try_from(
            read_u32_le(image, s_off.checked_add(4).ok_or(CiError::MalformedPe)?)
                .ok_or(CiError::MalformedPe)?,
        )
        .map_err(|_| CiError::MalformedPe)?;
        (true, s_off, c_off, c_sz)
    } else {
        (false, 0, 0, 0)
    };

    let cert_slice = if cert_off == 0 && cert_size == 0 {
        None
    } else {
        let cert_end = cert_off
            .checked_add(cert_size)
            .ok_or(CiError::MalformedPe)?;
        // Certificate table must lie strictly after PE headers and end at EOF
        // (no unhashed trailing bytes after the certificate table).
        if cert_off < size_of_headers || cert_end != image.len() || cert_size < 8 {
            return Err(CiError::MalformedPe);
        }
        Some(image.get(cert_off..cert_end).ok_or(CiError::MalformedPe)?)
    };

    let mut hasher = Hasher::new(alg);
    // 1. DOS header + PE headers up to CheckSum.
    hasher.update(image.get(..checksum_off).ok_or(CiError::MalformedPe)?);
    // 2. Between CheckSum and Certificate Table Data Directory (or end of headers).
    if has_sec_dir {
        hasher.update(
            image
                .get(checksum_end..sec_dir_off)
                .ok_or(CiError::MalformedPe)?,
        );
        let after_sec_dir = sec_dir_off.checked_add(8).ok_or(CiError::MalformedPe)?;
        hasher.update(
            image
                .get(after_sec_dir..size_of_headers)
                .ok_or(CiError::MalformedPe)?,
        );
    } else {
        hasher.update(
            image
                .get(checksum_end..size_of_headers)
                .ok_or(CiError::MalformedPe)?,
        );
    }

    // 3. Collect and sort non-empty sections by ascending `PointerToRawData`.
    let mut sections = [(0usize, 0usize); MAX_PE_SECTIONS];
    let mut count = 0usize;
    let mut idx = 0usize;
    while idx < num_sections {
        let sh_off = idx
            .checked_mul(40)
            .and_then(|o| sections_off.checked_add(o))
            .ok_or(CiError::MalformedPe)?;
        let raw_size = usize::try_from(
            read_u32_le(image, sh_off.checked_add(16).ok_or(CiError::MalformedPe)?)
                .ok_or(CiError::MalformedPe)?,
        )
        .map_err(|_| CiError::MalformedPe)?;
        let raw_ptr = usize::try_from(
            read_u32_le(image, sh_off.checked_add(20).ok_or(CiError::MalformedPe)?)
                .ok_or(CiError::MalformedPe)?,
        )
        .map_err(|_| CiError::MalformedPe)?;
        if raw_size > 0 {
            let raw_end = raw_ptr.checked_add(raw_size).ok_or(CiError::MalformedPe)?;
            if raw_ptr < size_of_headers || raw_end > image.len() {
                return Err(CiError::MalformedPe);
            }
            if cert_slice.is_some() && raw_end > cert_off {
                return Err(CiError::MalformedPe);
            }
            if let Some(slot) = sections.get_mut(count) {
                *slot = (raw_ptr, raw_size);
                count = count.checked_add(1).ok_or(CiError::MalformedPe)?;
            } else {
                return Err(CiError::MalformedPe);
            }
        }
        idx = idx.checked_add(1).ok_or(CiError::MalformedPe)?;
    }

    // Insertion sort on `sections[..count]` by `raw_ptr`.
    let mut i = 1usize;
    while i < count {
        let key = sections.get(i).copied().ok_or(CiError::MalformedPe)?;
        let mut j = i;
        while j > 0 {
            let prev_idx = j.checked_sub(1).ok_or(CiError::MalformedPe)?;
            let prev = sections
                .get(prev_idx)
                .copied()
                .ok_or(CiError::MalformedPe)?;
            if prev.0 <= key.0 {
                break;
            }
            if let Some(dst) = sections.get_mut(j) {
                *dst = prev;
            }
            j = prev_idx;
        }
        if let Some(dst) = sections.get_mut(j) {
            *dst = key;
        }
        i = i.checked_add(1).ok_or(CiError::MalformedPe)?;
    }

    // Hash sections in order; reject overlapping raw ranges.
    let mut sum_of_bytes_hashed = size_of_headers;
    let mut prev_end = size_of_headers;
    let mut s_idx = 0usize;
    while s_idx < count {
        let (raw_ptr, raw_size) = sections.get(s_idx).copied().ok_or(CiError::MalformedPe)?;
        if raw_ptr < prev_end {
            return Err(CiError::MalformedPe);
        }
        let raw_end = raw_ptr.checked_add(raw_size).ok_or(CiError::MalformedPe)?;
        hasher.update(image.get(raw_ptr..raw_end).ok_or(CiError::MalformedPe)?);
        sum_of_bytes_hashed = sum_of_bytes_hashed
            .checked_add(raw_size)
            .ok_or(CiError::MalformedPe)?;
        prev_end = raw_end;
        s_idx = s_idx.checked_add(1).ok_or(CiError::MalformedPe)?;
    }

    // 4. Hash extra data between `sum_of_bytes_hashed` and the certificate table (or EOF).
    let file_end_without_certs = image
        .len()
        .checked_sub(cert_size)
        .ok_or(CiError::MalformedPe)?;
    if sum_of_bytes_hashed > file_end_without_certs {
        return Err(CiError::MalformedPe);
    }
    if sum_of_bytes_hashed < file_end_without_certs {
        hasher.update(
            image
                .get(sum_of_bytes_hashed..file_end_without_certs)
                .ok_or(CiError::MalformedPe)?,
        );
    }

    Ok((hasher.finalize(), cert_slice))
}

/// Convenience wrapper returning the 32-byte Authenticode SHA-256 image digest.
#[cfg(any(test, feature = "selftest"))]
pub fn pe_authenticode_sha256(image: &[u8]) -> Result<[u8; 32], CiError> {
    let (digest, _) = pe_authenticode_digest(image, HashAlg::Sha256)?;
    digest.as_sha256().ok_or(CiError::MalformedPe)
}

// =========================================================================
// Strict Canonical DER TLV Reader (zero-alloc, bounded depth)
// =========================================================================

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    /// Full TLV bytes including tag and length prefix.
    raw: &'a [u8],
    /// Content octets only.
    value: &'a [u8],
}

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> DerReader<'a> {
    const fn new(data: &'a [u8], depth: usize) -> Result<Self, CiError> {
        if depth > MAX_DER_DEPTH {
            return Err(CiError::MalformedDer);
        }
        Ok(Self {
            data,
            pos: 0,
            depth,
        })
    }

    const fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn expect_end(&self) -> Result<(), CiError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(CiError::MalformedDer)
        }
    }

    fn read_tlv(&mut self) -> Result<Tlv<'a>, CiError> {
        let start = self.pos;
        let tag = *self.data.get(self.pos).ok_or(CiError::MalformedDer)?;
        // Reject high-tag-number form (low 5 bits all 1): none used in X.509/PKCS#7.
        if (tag & 0x1f) == 0x1f {
            return Err(CiError::MalformedDer);
        }
        let len_off = self.pos.checked_add(1).ok_or(CiError::MalformedDer)?;
        let len_byte = *self.data.get(len_off).ok_or(CiError::MalformedDer)?;
        let (content_off, content_len) = if len_byte < 0x80 {
            (
                len_off.checked_add(1).ok_or(CiError::MalformedDer)?,
                usize::from(len_byte),
            )
        } else {
            let nbytes = usize::from(len_byte & 0x7f);
            // Reject indefinite length (0) and > 4-byte lengths.
            if nbytes == 0 || nbytes > 4 {
                return Err(CiError::MalformedDer);
            }
            let bytes_start = len_off.checked_add(1).ok_or(CiError::MalformedDer)?;
            let bytes_end = bytes_start
                .checked_add(nbytes)
                .ok_or(CiError::MalformedDer)?;
            let len_slice = self
                .data
                .get(bytes_start..bytes_end)
                .ok_or(CiError::MalformedDer)?;
            // Canonical DER: first length byte must not be 0x00.
            if len_slice.first().copied() == Some(0) {
                return Err(CiError::MalformedDer);
            }
            let mut val = 0usize;
            for &b in len_slice {
                val = val
                    .checked_shl(8)
                    .and_then(|v| v.checked_add(usize::from(b)))
                    .ok_or(CiError::MalformedDer)?;
            }
            // Canonical DER: long form forbidden for length < 128.
            if val < 128 {
                return Err(CiError::MalformedDer);
            }
            (bytes_end, val)
        };
        let end = content_off
            .checked_add(content_len)
            .ok_or(CiError::MalformedDer)?;
        let raw = self.data.get(start..end).ok_or(CiError::MalformedDer)?;
        let value = self
            .data
            .get(content_off..end)
            .ok_or(CiError::MalformedDer)?;
        self.pos = end;
        Ok(Tlv { tag, raw, value })
    }

    fn read_tag(&mut self, expected: u8) -> Result<Tlv<'a>, CiError> {
        let tlv = self.read_tlv()?;
        if tlv.tag != expected {
            return Err(CiError::MalformedDer);
        }
        Ok(tlv)
    }

    fn child(&self, data: &'a [u8]) -> Result<Self, CiError> {
        let next = self.depth.checked_add(1).ok_or(CiError::MalformedDer)?;
        Self::new(data, next)
    }

    fn read_sequence(&mut self) -> Result<(Tlv<'a>, Self), CiError> {
        let tlv = self.read_tag(TAG_SEQUENCE)?;
        let r = self.child(tlv.value)?;
        Ok((tlv, r))
    }

    fn read_set(&mut self) -> Result<(Tlv<'a>, Self), CiError> {
        let tlv = self.read_tag(TAG_SET)?;
        let r = self.child(tlv.value)?;
        Ok((tlv, r))
    }

    fn read_oid(&mut self) -> Result<&'a [u8], CiError> {
        let tlv = self.read_tag(TAG_OID)?;
        if tlv.value.is_empty() {
            return Err(CiError::MalformedDer);
        }
        Ok(tlv.value)
    }

    fn read_octet_string(&mut self) -> Result<&'a [u8], CiError> {
        Ok(self.read_tag(TAG_OCTET_STRING)?.value)
    }

    /// Read a positive (non-negative) DER `INTEGER` and strip at most one
    /// canonical leading `0x00` sign-padding byte.
    fn read_positive_integer(&mut self) -> Result<&'a [u8], CiError> {
        let v = self.read_tag(TAG_INTEGER)?.value;
        let first = *v.first().ok_or(CiError::MalformedDer)?;
        // Negative integers have MSB set without leading 0x00.
        if (first & 0x80) != 0 {
            return Err(CiError::MalformedDer);
        }
        if first == 0x00 {
            if v.len() == 1 {
                return Ok(v);
            }
            let second = *v.get(1).ok_or(CiError::MalformedDer)?;
            // Canonical DER: leading 0x00 is only valid if next byte has MSB set.
            if (second & 0x80) == 0 {
                return Err(CiError::MalformedDer);
            }
            return v.get(1..).ok_or(CiError::MalformedDer);
        }
        Ok(v)
    }

    fn read_small_uint(&mut self) -> Result<u64, CiError> {
        let bytes = self.read_positive_integer()?;
        if bytes.len() > 8 {
            return Err(CiError::MalformedDer);
        }
        let mut acc = 0u64;
        for &b in bytes {
            acc = acc
                .checked_shl(8)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or(CiError::MalformedDer)?;
        }
        Ok(acc)
    }

    /// Read a DER `BIT STRING`, returning `(unused_bits, content_bytes)`.
    fn read_bit_string(&mut self) -> Result<(u8, &'a [u8]), CiError> {
        let v = self.read_tag(TAG_BIT_STRING)?.value;
        let unused = *v.first().ok_or(CiError::MalformedDer)?;
        let body = v.get(1..).ok_or(CiError::MalformedDer)?;
        if unused > 7 || (body.is_empty() && unused != 0) {
            return Err(CiError::MalformedDer);
        }
        if unused > 0 {
            let last = *body.last().ok_or(CiError::MalformedDer)?;
            let mask = (1u8.checked_shl(u32::from(unused)).unwrap_or(0)).wrapping_sub(1);
            if (last & mask) != 0 {
                return Err(CiError::MalformedDer);
            }
        }
        Ok((unused, body))
    }

    fn read_boolean(&mut self) -> Result<bool, CiError> {
        let v = self.read_tag(TAG_BOOLEAN)?.value;
        if v.len() != 1 {
            return Err(CiError::MalformedDer);
        }
        match *v.first().ok_or(CiError::MalformedDer)? {
            0x00 => Ok(false),
            0xff => Ok(true),
            _ => Err(CiError::MalformedDer),
        }
    }

    /// Read a DER `AlgorithmIdentifier`, returning `(oid, raw_tlv)`.
    ///
    /// Permits only absent parameters or a canonical DER `NULL` (`0x05 0x00`),
    /// preventing arbitrary parameter stuffing or outer-certificate malleability.
    fn read_algorithm_id(&mut self) -> Result<(&'a [u8], &'a [u8]), CiError> {
        let (tlv, mut seq) = self.read_sequence()?;
        let oid = seq.read_oid()?;
        if !seq.is_empty() {
            let param = seq.read_tag(TAG_NULL)?;
            if !param.value.is_empty() {
                return Err(CiError::MalformedDer);
            }
            seq.expect_end()?;
        }
        Ok((oid, tlv.raw))
    }

    /// Read a SubjectPublicKeyInfo `AlgorithmIdentifier`: requires canonical
    /// absent-or-NULL parameters for RSA keys, and at most one TLV parameter
    /// for unrecognized key types (such as ECDSA curve OIDs in unused bag certs).
    fn read_spki_algorithm_oid(&mut self) -> Result<&'a [u8], CiError> {
        let (_, mut seq) = self.read_sequence()?;
        let oid = seq.read_oid()?;
        if !seq.is_empty() {
            if oid == OID_RSA_ENCRYPTION {
                let param = seq.read_tag(TAG_NULL)?;
                if !param.value.is_empty() {
                    return Err(CiError::MalformedDer);
                }
            } else {
                let _ = seq.read_tlv()?;
            }
            seq.expect_end()?;
        }
        Ok(oid)
    }
}

// =========================================================================
// Stack-Only Big-Integer RSA-PKCS#1 v1.5 Verifier (2048..=4096 bits)
// =========================================================================

fn load_big_endian(bytes: &[u8], k: usize) -> Result<[u64; RSA_MAX_LIMBS], CiError> {
    if k == 0 || k > RSA_MAX_LIMBS {
        return Err(CiError::KeyTooSmall);
    }
    let max_bytes = k.checked_mul(8).ok_or(CiError::MalformedX509)?;
    if bytes.len() > max_bytes {
        return Err(CiError::SignatureInvalid);
    }
    let mut limbs = [0u64; RSA_MAX_LIMBS];
    let mut bit_idx = 0usize;
    for &b in bytes.iter().rev() {
        let limb_idx = bit_idx >> 3;
        let shift = u32::try_from((bit_idx & 7).wrapping_mul(8)).unwrap_or(0);
        if let Some(slot) = limbs.get_mut(limb_idx) {
            *slot |= u64::from(b).wrapping_shl(shift);
        }
        bit_idx = bit_idx.wrapping_add(1);
    }
    Ok(limbs)
}

fn store_big_endian(limbs: &[u64; RSA_MAX_LIMBS], out: &mut [u8]) {
    let mut byte_idx = 0usize;
    for dst in out.iter_mut().rev() {
        let limb_idx = byte_idx >> 3;
        let shift = u32::try_from((byte_idx & 7).wrapping_mul(8)).unwrap_or(0);
        let word = limbs.get(limb_idx).copied().unwrap_or(0);
        *dst = (word.wrapping_shr(shift) & 0xff) as u8;
        byte_idx = byte_idx.wrapping_add(1);
    }
}

/// Compare `a[..k] >= b[..k]`.
fn limbs_ge(a: &[u64], b: &[u64], k: usize) -> bool {
    let mut i = k;
    while i > 0 {
        i = i.wrapping_sub(1);
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        if av != bv {
            return av > bv;
        }
    }
    true
}

/// `a[..k] -= b[..k]` (assumes `a >= b` or borrow ignored when top carry was 1).
fn limbs_sub_assign(a: &mut [u64], b: &[u64], k: usize) {
    let mut borrow = 0u64;
    let mut i = 0usize;
    while i < k {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        let (d1, b1) = av.overflowing_sub(bv);
        let (d2, b2) = d1.overflowing_sub(borrow);
        if let Some(slot) = a.get_mut(i) {
            *slot = d2;
        }
        borrow = u64::from(b1 || b2);
        i = i.wrapping_add(1);
    }
}

/// Compute `-n0^{-1} mod 2^64` for odd `n0`.
fn mont_n0_inv(n0: u64) -> u64 {
    let mut inv = 1u64;
    let mut step = 0u8;
    while step < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(inv)));
        step = step.wrapping_add(1);
    }
    inv.wrapping_neg()
}

/// Compute `R^2 mod n` where `R = 2^(64*k)` via `2 * 64 * k` modular doublings of `1`.
fn mont_r2(n: &[u64; RSA_MAX_LIMBS], k: usize) -> [u64; RSA_MAX_LIMBS] {
    let mut r = [0u64; RSA_MAX_LIMBS];
    if let Some(slot) = r.first_mut() {
        *slot = 1;
    }
    let total_bits = k.wrapping_mul(128);
    let mut bit = 0usize;
    while bit < total_bits {
        // Double `r` in place.
        let mut carry = 0u64;
        let mut i = 0usize;
        while i < k {
            let v = r.get(i).copied().unwrap_or(0);
            let next_carry = v >> 63;
            if let Some(slot) = r.get_mut(i) {
                *slot = (v << 1) | carry;
            }
            carry = next_carry;
            i = i.wrapping_add(1);
        }
        if carry != 0 || limbs_ge(&r, n, k) {
            limbs_sub_assign(&mut r, n, k);
        }
        bit = bit.wrapping_add(1);
    }
    r
}

/// CIOS Montgomery multiplication: `a * b * R^{-1} mod n` (`k <= RSA_MAX_LIMBS`).
fn mont_mul(
    a: &[u64; RSA_MAX_LIMBS],
    b: &[u64; RSA_MAX_LIMBS],
    n: &[u64; RSA_MAX_LIMBS],
    k: usize,
    n0_inv: u64,
) -> [u64; RSA_MAX_LIMBS] {
    let mut t = [0u64; RSA_MAX_LIMBS + 2];
    let n0 = u128::from(n.first().copied().unwrap_or(0));
    let mut i = 0usize;
    while i < k {
        let ai = u128::from(a.get(i).copied().unwrap_or(0));
        let mut carry = 0u128;
        let mut j = 0usize;
        while j < k {
            let bj = u128::from(b.get(j).copied().unwrap_or(0));
            let tj = u128::from(t.get(j).copied().unwrap_or(0));
            let prod = ai.wrapping_mul(bj).wrapping_add(tj).wrapping_add(carry);
            if let Some(slot) = t.get_mut(j) {
                *slot = prod as u64;
            }
            carry = prod >> 64;
            j = j.wrapping_add(1);
        }
        let tk = u128::from(t.get(k).copied().unwrap_or(0));
        let sum = tk.wrapping_add(carry);
        if let Some(slot) = t.get_mut(k) {
            *slot = sum as u64;
        }
        if let Some(slot) = t.get_mut(k.wrapping_add(1)) {
            *slot = (sum >> 64) as u64;
        }

        // Montgomery reduction pass.
        let t0 = t.first().copied().unwrap_or(0);
        let m = u128::from(t0.wrapping_mul(n0_inv));
        let mut c = u128::from(t0).wrapping_add(m.wrapping_mul(n0)) >> 64;
        let mut rj = 1usize;
        while rj < k {
            let tj = u128::from(t.get(rj).copied().unwrap_or(0));
            let nj = u128::from(n.get(rj).copied().unwrap_or(0));
            let prod = tj.wrapping_add(m.wrapping_mul(nj)).wrapping_add(c);
            if let Some(slot) = t.get_mut(rj.wrapping_sub(1)) {
                *slot = prod as u64;
            }
            c = prod >> 64;
            rj = rj.wrapping_add(1);
        }
        let tk2 = u128::from(t.get(k).copied().unwrap_or(0));
        let sum2 = tk2.wrapping_add(c);
        if let Some(slot) = t.get_mut(k.wrapping_sub(1)) {
            *slot = sum2 as u64;
        }
        let tk1 = t.get(k.wrapping_add(1)).copied().unwrap_or(0);
        if let Some(slot) = t.get_mut(k) {
            *slot = tk1.wrapping_add((sum2 >> 64) as u64);
        }
        if let Some(slot) = t.get_mut(k.wrapping_add(1)) {
            *slot = 0;
        }
        i = i.wrapping_add(1);
    }

    if t.get(k).copied().unwrap_or(0) != 0 || limbs_ge(&t, n, k) {
        limbs_sub_assign(&mut t, n, k);
    }
    let mut out = [0u64; RSA_MAX_LIMBS];
    if let (Some(dst), Some(src)) = (out.get_mut(..k), t.get(..k)) {
        dst.copy_from_slice(src);
    }
    out
}

/// Verify an RSASSA-PKCS1-v1_5 signature (`2048..=4096`-bit RSA modulus, odd
/// public exponent `e >= 3`, SHA-256 / SHA-384 / SHA-512).
///
/// Enforces exact RFC 8017 §8.2.2 EMSA-PKCS1-v1_5 padding (`0x00 || 0x01 ||
/// 0xFF..0xFF || 0x00 || DigestInfo`) with zero trailing garbage, defeating
/// Bleichenbacher `e=3` forgery variants.
pub fn rsa_verify_pkcs1v15(
    modulus: &[u8],
    exponent: u64,
    alg: HashAlg,
    digest: &[u8],
    signature: &[u8],
) -> Result<(), CiError> {
    if digest.len() != alg.digest_len() {
        return Err(CiError::DigestMismatch);
    }
    // Strip any leading zero bytes on modulus (DER integer reader already strips
    // canonical sign byte, but direct callers may pass padded bytes).
    let mod_start = modulus
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(modulus.len());
    let modulus = modulus.get(mod_start..).ok_or(CiError::KeyTooSmall)?;
    let mod_len = modulus.len();
    if mod_len < RSA_MIN_BYTES {
        return Err(CiError::KeyTooSmall);
    }
    if mod_len > RSA_MAX_BYTES {
        return Err(CiError::UnsupportedAlgorithm);
    }
    if exponent < 3 || (exponent & 1) == 0 {
        return Err(CiError::SignatureInvalid);
    }
    // Modulus must be odd.
    if (modulus.last().copied().unwrap_or(0) & 1) == 0 {
        return Err(CiError::MalformedX509);
    }
    if signature.len() != mod_len {
        return Err(CiError::SignatureInvalid);
    }

    let k = mod_len.div_ceil(8);
    let n = load_big_endian(modulus, k)?;
    let sig = load_big_endian(signature, k)?;
    // Require `0 <= sig < n`.
    if limbs_ge(&sig, &n, k) {
        return Err(CiError::SignatureInvalid);
    }

    let n0_inv = mont_n0_inv(n.first().copied().unwrap_or(0));
    let r2 = mont_r2(&n, k);
    let mut one = [0u64; RSA_MAX_LIMBS];
    if let Some(slot) = one.first_mut() {
        *slot = 1;
    }

    let base_m = mont_mul(&sig, &r2, &n, k, n0_inv);
    let mut acc_m = mont_mul(&one, &r2, &n, k, n0_inv);

    // Binary exponentiation from MSB of `exponent` down to bit 0.
    let leading = exponent.leading_zeros();
    let bits = 64u32.saturating_sub(leading);
    let mut bit = bits;
    while bit > 0 {
        bit = bit.wrapping_sub(1);
        acc_m = mont_mul(&acc_m, &acc_m, &n, k, n0_inv);
        if ((exponent >> bit) & 1) != 0 {
            acc_m = mont_mul(&acc_m, &base_m, &n, k, n0_inv);
        }
    }
    let em_limbs = mont_mul(&acc_m, &one, &n, k, n0_inv);
    let mut em_buf = [0u8; RSA_MAX_BYTES];
    let em = em_buf.get_mut(..mod_len).ok_or(CiError::SignatureInvalid)?;
    store_big_endian(&em_limbs, em);

    // Build exact expected EMSA-PKCS1-v1_5 block and compare in constant time.
    let prefix = alg.pkcs1_prefix();
    let t_len = prefix
        .len()
        .checked_add(digest.len())
        .ok_or(CiError::SignatureInvalid)?;
    // Need `0x00 || 0x01 || (>= 8 bytes of 0xFF) || 0x00 || DigestInfo`.
    let min_len = t_len.checked_add(11).ok_or(CiError::SignatureInvalid)?;
    if mod_len < min_len {
        return Err(CiError::SignatureInvalid);
    }
    let sep_idx = mod_len
        .checked_sub(t_len)
        .and_then(|v| v.checked_sub(1))
        .ok_or(CiError::SignatureInvalid)?;
    let mut expected_buf = [0xffu8; RSA_MAX_BYTES];
    let expected = expected_buf
        .get_mut(..mod_len)
        .ok_or(CiError::SignatureInvalid)?;
    if let Some(b0) = expected.first_mut() {
        *b0 = 0x00;
    }
    if let Some(b1) = expected.get_mut(1) {
        *b1 = 0x01;
    }
    if let Some(sep) = expected.get_mut(sep_idx) {
        *sep = 0x00;
    }
    let prefix_start = sep_idx.checked_add(1).ok_or(CiError::SignatureInvalid)?;
    let digest_start = prefix_start
        .checked_add(prefix.len())
        .ok_or(CiError::SignatureInvalid)?;
    if let Some(dst) = expected.get_mut(prefix_start..digest_start) {
        dst.copy_from_slice(prefix);
    } else {
        return Err(CiError::SignatureInvalid);
    }
    if let Some(dst) = expected.get_mut(digest_start..mod_len) {
        dst.copy_from_slice(digest);
    } else {
        return Err(CiError::SignatureInvalid);
    }

    if ct_eq(em, expected) {
        Ok(())
    } else {
        Err(CiError::SignatureInvalid)
    }
}

// =========================================================================
// X.509 v3 Certificate Parser & Chain Validator
// =========================================================================

/// Parsed RSA SubjectPublicKeyInfo.
#[derive(Debug, Clone, Copy)]
pub struct RsaPubKey<'a> {
    pub modulus: &'a [u8],
    pub exponent: u64,
}

/// Parsed X.509 certificate (zero-copy over DER bytes).
#[derive(Debug, Clone, Copy)]
pub struct X509Cert<'a> {
    /// Complete certificate DER bytes.
    pub der: &'a [u8],
    /// Exact `tbsCertificate` DER bytes (for signature verification and `dbx` TBS hash).
    pub tbs_raw: &'a [u8],
    /// Certificate serial number (raw DER `INTEGER` value octets).
    pub serial: &'a [u8],
    /// Exact `issuer` DER `SEQUENCE` bytes.
    pub issuer_raw: &'a [u8],
    /// Exact `subject` DER `SEQUENCE` bytes.
    pub subject_raw: &'a [u8],
    /// Outer signature algorithm (must match `tbsCertificate.signature`).
    pub sig_alg: Option<HashAlg>,
    /// Outer signature value bytes (bit-aligned).
    pub sig_value: &'a [u8],
    /// RSA public key (when SubjectPublicKeyInfo is `rsaEncryption`).
    pub rsa_key: Option<RsaPubKey<'a>>,
    /// `BasicConstraints.cA`.
    pub is_ca: bool,
    /// Optional `BasicConstraints.pathLenConstraint`.
    pub path_len: Option<u32>,
    /// True if `KeyUsage` extension is present.
    pub has_key_usage: bool,
    /// `KeyUsage.digitalSignature` (bit 0).
    pub ku_digital_signature: bool,
    /// `KeyUsage.keyCertSign` (bit 5).
    pub ku_key_cert_sign: bool,
    /// True if `ExtKeyUsage` extension is present.
    pub has_eku: bool,
    /// True if EKU permits general code signing (`codeSigning`, Windows System, or WHQL).
    pub eku_code_signing: bool,
    /// True if EKU permits Windows kernel-mode drivers (Windows System Component or WHQL).
    pub eku_kernel_driver: bool,
}

/// Parse a strict DER-encoded X.509 certificate.
pub fn parse_x509(der: &[u8]) -> Result<X509Cert<'_>, CiError> {
    let mut top = DerReader::new(der, 0).map_err(|_| CiError::MalformedX509)?;
    let (cert_tlv, mut cert) = top.read_sequence().map_err(|_| CiError::MalformedX509)?;
    top.expect_end().map_err(|_| CiError::MalformedX509)?;

    let (tbs_tlv, mut tbs) = cert.read_sequence().map_err(|_| CiError::MalformedX509)?;
    let (outer_sig_oid, outer_sig_raw) = cert
        .read_algorithm_id()
        .map_err(|_| CiError::MalformedX509)?;
    let (sig_unused, sig_value) = cert.read_bit_string().map_err(|_| CiError::MalformedX509)?;
    if sig_unused != 0 {
        return Err(CiError::MalformedX509);
    }
    cert.expect_end().map_err(|_| CiError::MalformedX509)?;

    // Optional `[0] EXPLICIT version` (DER forbids explicitly encoding DEFAULT v1 = 0).
    let version = if tbs.peek_tag() == Some(0xa0) {
        let v_tlv = tbs.read_tag(0xa0).map_err(|_| CiError::MalformedX509)?;
        let mut vr = tbs.child(v_tlv.value).map_err(|_| CiError::MalformedX509)?;
        let ver = vr.read_small_uint().map_err(|_| CiError::MalformedX509)?;
        vr.expect_end().map_err(|_| CiError::MalformedX509)?;
        if ver == 0 || ver > 2 {
            return Err(CiError::MalformedX509);
        }
        ver
    } else {
        0
    };

    // serialNumber INTEGER (keep raw value octets for SignerInfo IssuerAndSerialNumber match).
    let serial = tbs
        .read_tag(TAG_INTEGER)
        .map_err(|_| CiError::MalformedX509)?
        .value;
    if serial.is_empty() {
        return Err(CiError::MalformedX509);
    }

    // signature AlgorithmIdentifier (RFC 5280 §4.1.1.2: exact DER match with outer signatureAlgorithm).
    let (inner_sig_oid, inner_sig_raw) = tbs
        .read_algorithm_id()
        .map_err(|_| CiError::MalformedX509)?;
    if inner_sig_oid != outer_sig_oid || inner_sig_raw != outer_sig_raw {
        return Err(CiError::MalformedX509);
    }

    // issuer Name (SEQUENCE)
    let (issuer_tlv, _) = tbs.read_sequence().map_err(|_| CiError::MalformedX509)?;
    // validity SEQUENCE { notBefore, notAfter }
    let (_, mut val) = tbs.read_sequence().map_err(|_| CiError::MalformedX509)?;
    let _ = val.read_tlv().map_err(|_| CiError::MalformedX509)?;
    let _ = val.read_tlv().map_err(|_| CiError::MalformedX509)?;
    val.expect_end().map_err(|_| CiError::MalformedX509)?;
    // subject Name (SEQUENCE)
    let (subject_tlv, _) = tbs.read_sequence().map_err(|_| CiError::MalformedX509)?;

    // subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey BIT STRING }
    let (_, mut spki) = tbs.read_sequence().map_err(|_| CiError::MalformedX509)?;
    let spki_oid = spki
        .read_spki_algorithm_oid()
        .map_err(|_| CiError::MalformedX509)?;
    let (pk_unused, pk_bytes) = spki.read_bit_string().map_err(|_| CiError::MalformedX509)?;
    spki.expect_end().map_err(|_| CiError::MalformedX509)?;

    let rsa_key = if spki_oid == OID_RSA_ENCRYPTION {
        if pk_unused != 0 {
            return Err(CiError::MalformedX509);
        }
        let mut pk_r = tbs.child(pk_bytes).map_err(|_| CiError::MalformedX509)?;
        let (_, mut rsa_seq) = pk_r.read_sequence().map_err(|_| CiError::MalformedX509)?;
        pk_r.expect_end().map_err(|_| CiError::MalformedX509)?;
        let modulus = rsa_seq
            .read_positive_integer()
            .map_err(|_| CiError::MalformedX509)?;
        let exponent = rsa_seq
            .read_small_uint()
            .map_err(|_| CiError::MalformedX509)?;
        rsa_seq.expect_end().map_err(|_| CiError::MalformedX509)?;
        Some(RsaPubKey { modulus, exponent })
    } else {
        None
    };

    // Optional issuerUniqueID [1] IMPLICIT, subjectUniqueID [2] IMPLICIT, extensions [3] EXPLICIT.
    if tbs.peek_tag() == Some(0x81) {
        let _ = tbs.read_tag(0x81).map_err(|_| CiError::MalformedX509)?;
    }
    if tbs.peek_tag() == Some(0x82) {
        let _ = tbs.read_tag(0x82).map_err(|_| CiError::MalformedX509)?;
    }

    let mut is_ca = false;
    let mut path_len: Option<u32> = None;
    let mut has_key_usage = false;
    let mut ku_digital_signature = false;
    let mut ku_key_cert_sign = false;
    let mut has_eku = false;
    let mut eku_code_signing = false;
    let mut eku_kernel_driver = false;
    let mut seen_ext_oids: [&[u8]; MAX_X509_EXTS] = [&[]; MAX_X509_EXTS];
    let mut seen_ext_count = 0usize;

    if tbs.peek_tag() == Some(0xa3) {
        if version != 2 {
            return Err(CiError::MalformedX509);
        }
        let exts_wrap = tbs.read_tag(0xa3).map_err(|_| CiError::MalformedX509)?;
        let mut wr = tbs
            .child(exts_wrap.value)
            .map_err(|_| CiError::MalformedX509)?;
        let (_, mut exts) = wr.read_sequence().map_err(|_| CiError::MalformedX509)?;
        wr.expect_end().map_err(|_| CiError::MalformedX509)?;

        while !exts.is_empty() {
            let (_, mut ext) = exts.read_sequence().map_err(|_| CiError::MalformedX509)?;
            let ext_oid = ext.read_oid().map_err(|_| CiError::MalformedX509)?;
            // RFC 5280 §4.2: a certificate must not include more than one
            // instance of any particular extension OID.
            let mut prev = 0usize;
            while prev < seen_ext_count {
                if seen_ext_oids.get(prev).copied() == Some(ext_oid) {
                    return Err(CiError::MalformedX509);
                }
                prev = prev.wrapping_add(1);
            }
            if let Some(slot) = seen_ext_oids.get_mut(seen_ext_count) {
                *slot = ext_oid;
                seen_ext_count = seen_ext_count.wrapping_add(1);
            } else {
                return Err(CiError::MalformedX509);
            }

            let critical = if ext.peek_tag() == Some(TAG_BOOLEAN) {
                let b = ext.read_boolean().map_err(|_| CiError::MalformedX509)?;
                // DER forbids explicitly encoding `DEFAULT FALSE`.
                if !b {
                    return Err(CiError::MalformedX509);
                }
                true
            } else {
                false
            };
            let ext_val = ext
                .read_octet_string()
                .map_err(|_| CiError::MalformedX509)?;
            ext.expect_end().map_err(|_| CiError::MalformedX509)?;

            if ext_oid == OID_EXT_BASIC_CONSTRAINTS {
                let mut bcr = exts.child(ext_val).map_err(|_| CiError::MalformedX509)?;
                let (_, mut bc) = bcr.read_sequence().map_err(|_| CiError::MalformedX509)?;
                bcr.expect_end().map_err(|_| CiError::MalformedX509)?;
                if bc.peek_tag() == Some(TAG_BOOLEAN) {
                    let b = bc.read_boolean().map_err(|_| CiError::MalformedX509)?;
                    // DER forbids explicitly encoding `cA DEFAULT FALSE`.
                    if !b {
                        return Err(CiError::MalformedX509);
                    }
                    is_ca = true;
                }
                if bc.peek_tag() == Some(TAG_INTEGER) {
                    // RFC 5280 §4.2.1.9: `pathLenConstraint` is only valid when `cA` is TRUE.
                    if !is_ca {
                        return Err(CiError::MalformedX509);
                    }
                    let pl = bc.read_small_uint().map_err(|_| CiError::MalformedX509)?;
                    path_len = Some(u32::try_from(pl).map_err(|_| CiError::MalformedX509)?);
                }
                bc.expect_end().map_err(|_| CiError::MalformedX509)?;
            } else if ext_oid == OID_EXT_KEY_USAGE {
                has_key_usage = true;
                let mut kur = exts.child(ext_val).map_err(|_| CiError::MalformedX509)?;
                let (_u, bits) = kur.read_bit_string().map_err(|_| CiError::MalformedX509)?;
                kur.expect_end().map_err(|_| CiError::MalformedX509)?;
                let first_byte = bits.first().copied().unwrap_or(0);
                ku_digital_signature = (first_byte & 0x80) != 0;
                ku_key_cert_sign = (first_byte & 0x04) != 0;
            } else if ext_oid == OID_EXT_EKU {
                has_eku = true;
                let mut ekur = exts.child(ext_val).map_err(|_| CiError::MalformedX509)?;
                let (_, mut seq) = ekur.read_sequence().map_err(|_| CiError::MalformedX509)?;
                ekur.expect_end().map_err(|_| CiError::MalformedX509)?;
                while !seq.is_empty() {
                    let oid = seq.read_oid().map_err(|_| CiError::MalformedX509)?;
                    if oid == OID_EKU_WINDOWS_SYSTEM || oid == OID_EKU_WHQL {
                        eku_kernel_driver = true;
                        eku_code_signing = true;
                    } else if oid == OID_EKU_CODE_SIGNING {
                        eku_code_signing = true;
                    }
                }
            } else if critical {
                // RFC 5280 §4.2: unrecognized critical extensions must be rejected.
                return Err(CiError::MalformedX509);
            }
        }
    }
    tbs.expect_end().map_err(|_| CiError::MalformedX509)?;

    Ok(X509Cert {
        der: cert_tlv.raw,
        tbs_raw: tbs_tlv.raw,
        serial,
        issuer_raw: issuer_tlv.raw,
        subject_raw: subject_tlv.raw,
        sig_alg: HashAlg::from_rsa_sig_oid(outer_sig_oid),
        sig_value,
        rsa_key,
        is_ca,
        path_len,
        has_key_usage,
        ku_digital_signature,
        ku_key_cert_sign,
        has_eku,
        eku_code_signing,
        eku_kernel_driver,
    })
}

fn verify_cert_issued_by(child: &X509Cert<'_>, issuer: &X509Cert<'_>) -> Result<(), CiError> {
    if child.issuer_raw != issuer.subject_raw {
        return Err(CiError::UntrustedChain);
    }
    let sig_alg = child.sig_alg.ok_or(CiError::UnsupportedAlgorithm)?;
    let key = issuer.rsa_key.ok_or(CiError::UnsupportedAlgorithm)?;
    let digest = hash_one(sig_alg, child.tbs_raw);
    rsa_verify_pkcs1v15(
        key.modulus,
        key.exponent,
        sig_alg,
        digest.as_bytes(),
        child.sig_value,
    )
}

fn consume_budget(budget: &mut usize, err: CiError) -> Result<(), CiError> {
    if let Some(next) = budget.checked_sub(1) {
        *budget = next;
        Ok(())
    } else {
        Err(err)
    }
}

/// Outcome of attempting to verify that `issuer` signed `child`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IssuerMatch {
    Matched,
    Mismatch,
}

/// Check if `issuer` cryptographically signed `child`, propagating RSA budget
/// exhaustion as a hard [`CiError::BudgetExceeded`] error rather than silently
/// treating it as a non-match.
fn check_cert_issued_by_budgeted(
    child: &X509Cert<'_>,
    issuer: &X509Cert<'_>,
    rsa_budget: &mut usize,
) -> Result<IssuerMatch, CiError> {
    if child.issuer_raw != issuer.subject_raw {
        return Ok(IssuerMatch::Mismatch);
    }
    consume_budget(rsa_budget, CiError::BudgetExceeded)?;
    match verify_cert_issued_by(child, issuer) {
        Ok(()) => Ok(IssuerMatch::Matched),
        Err(_) => Ok(IssuerMatch::Mismatch),
    }
}

// =========================================================================
// UEFI EFI_SIGNATURE_LIST Parser (`db` / `dbx`, UEFI Spec §32.4.1)
// =========================================================================

/// One entry yielded from a UEFI `EFI_SIGNATURE_LIST` stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfiSigEntry<'a> {
    /// `EFI_CERT_SHA256_GUID`: 32-byte image or cert SHA-256 digest.
    Sha256(&'a [u8; 32]),
    /// `EFI_CERT_SHA384_GUID`: 48-byte image or cert SHA-384 digest.
    Sha384(&'a [u8; 48]),
    /// `EFI_CERT_SHA512_GUID`: 64-byte image or cert SHA-512 digest.
    Sha512(&'a [u8; 64]),
    /// `EFI_CERT_X509_GUID`: DER-encoded X.509 certificate.
    X509(&'a [u8]),
    /// `EFI_CERT_X509_SHA256_GUID`: 32-byte TBS SHA-256 hash (used in `dbx`).
    X509TbsSha256(&'a [u8; 32]),
    /// `EFI_CERT_X509_SHA384_GUID`: 48-byte TBS SHA-384 hash (used in `dbx`).
    X509TbsSha384(&'a [u8; 48]),
    /// `EFI_CERT_X509_SHA512_GUID`: 64-byte TBS SHA-512 hash (used in `dbx`).
    X509TbsSha512(&'a [u8; 64]),
}

/// Iterate every recognized entry in a UEFI `EFI_SIGNATURE_LIST` byte stream.
///
/// Rejects truncated or misaligned lists with [`CiError::MalformedSignatureList`].
fn for_each_efi_sig<'a, F>(bytes: &'a [u8], mut f: F) -> Result<(), CiError>
where
    F: FnMut(EfiSigEntry<'a>) -> Result<bool, CiError>,
{
    let mut pos = 0usize;
    while pos < bytes.len() {
        let hdr_end = pos.checked_add(28).ok_or(CiError::MalformedSignatureList)?;
        let guid = bytes
            .get(pos..pos.checked_add(16).ok_or(CiError::MalformedSignatureList)?)
            .ok_or(CiError::MalformedSignatureList)?;
        let list_size = usize::try_from(
            read_u32_le(
                bytes,
                pos.checked_add(16).ok_or(CiError::MalformedSignatureList)?,
            )
            .ok_or(CiError::MalformedSignatureList)?,
        )
        .map_err(|_| CiError::MalformedSignatureList)?;
        let header_size = usize::try_from(
            read_u32_le(
                bytes,
                pos.checked_add(20).ok_or(CiError::MalformedSignatureList)?,
            )
            .ok_or(CiError::MalformedSignatureList)?,
        )
        .map_err(|_| CiError::MalformedSignatureList)?;
        let sig_size = usize::try_from(
            read_u32_le(
                bytes,
                pos.checked_add(24).ok_or(CiError::MalformedSignatureList)?,
            )
            .ok_or(CiError::MalformedSignatureList)?,
        )
        .map_err(|_| CiError::MalformedSignatureList)?;

        let list_end = pos
            .checked_add(list_size)
            .ok_or(CiError::MalformedSignatureList)?;
        let data_start = hdr_end
            .checked_add(header_size)
            .ok_or(CiError::MalformedSignatureList)?;
        if list_size < 28 || list_end > bytes.len() || data_start > list_end || sig_size <= 16 {
            return Err(CiError::MalformedSignatureList);
        }
        let data_len = list_end
            .checked_sub(data_start)
            .ok_or(CiError::MalformedSignatureList)?;
        if data_len.checked_rem(sig_size) != Some(0) {
            return Err(CiError::MalformedSignatureList);
        }

        let mut cur = data_start;
        while cur < list_end {
            let entry_end = cur
                .checked_add(sig_size)
                .ok_or(CiError::MalformedSignatureList)?;
            // Skip 16-byte `SignatureOwner` GUID.
            let payload_start = cur.checked_add(16).ok_or(CiError::MalformedSignatureList)?;
            let payload = bytes
                .get(payload_start..entry_end)
                .ok_or(CiError::MalformedSignatureList)?;
            let stop = if guid == EFI_CERT_SHA256_GUID {
                let arr: &[u8; 32] = payload
                    .try_into()
                    .map_err(|_| CiError::MalformedSignatureList)?;
                f(EfiSigEntry::Sha256(arr))?
            } else if guid == EFI_CERT_SHA384_GUID {
                let arr: &[u8; 48] = payload
                    .try_into()
                    .map_err(|_| CiError::MalformedSignatureList)?;
                f(EfiSigEntry::Sha384(arr))?
            } else if guid == EFI_CERT_SHA512_GUID {
                let arr: &[u8; 64] = payload
                    .try_into()
                    .map_err(|_| CiError::MalformedSignatureList)?;
                f(EfiSigEntry::Sha512(arr))?
            } else if guid == EFI_CERT_X509_GUID {
                f(EfiSigEntry::X509(payload))?
            } else if guid == EFI_CERT_X509_SHA256_GUID {
                // 32-byte TBS SHA-256 + 16-byte EFI_TIME TimeOfRevocation = 48 bytes.
                if payload.len() != 48 {
                    return Err(CiError::MalformedSignatureList);
                }
                let arr: &[u8; 32] = payload
                    .get(..32)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(CiError::MalformedSignatureList)?;
                f(EfiSigEntry::X509TbsSha256(arr))?
            } else if guid == EFI_CERT_X509_SHA384_GUID {
                // 48-byte TBS SHA-384 + 16-byte EFI_TIME TimeOfRevocation = 64 bytes.
                if payload.len() != 64 {
                    return Err(CiError::MalformedSignatureList);
                }
                let arr: &[u8; 48] = payload
                    .get(..48)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(CiError::MalformedSignatureList)?;
                f(EfiSigEntry::X509TbsSha384(arr))?
            } else if guid == EFI_CERT_X509_SHA512_GUID {
                // 64-byte TBS SHA-512 + 16-byte EFI_TIME TimeOfRevocation = 80 bytes.
                if payload.len() != 80 {
                    return Err(CiError::MalformedSignatureList);
                }
                let arr: &[u8; 64] = payload
                    .get(..64)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(CiError::MalformedSignatureList)?;
                f(EfiSigEntry::X509TbsSha512(arr))?
            } else {
                false
            };
            if stop {
                return Ok(());
            }
            cur = entry_end;
        }
        pos = list_end;
    }
    Ok(())
}

/// Validate a raw UEFI `EFI_SIGNATURE_LIST` stream and count its recognized entries.
pub fn verify_efi_signature_list(bytes: &[u8]) -> Result<usize, CiError> {
    let mut count = 0usize;
    for_each_efi_sig(bytes, |_| {
        count = count
            .checked_add(1)
            .ok_or(CiError::MalformedSignatureList)?;
        Ok(false)
    })?;
    Ok(count)
}

/// Cached Authenticode PE digests so one image is hashed at most once per algorithm.
struct PeDigestCache<'a> {
    image: &'a [u8],
    sha256: [u8; 32],
    sha384: Option<[u8; 48]>,
    sha512: Option<[u8; 64]>,
}

impl<'a> PeDigestCache<'a> {
    fn new(image: &'a [u8], sha256: [u8; 32]) -> Self {
        Self {
            image,
            sha256,
            sha384: None,
            sha512: None,
        }
    }

    fn sha384(&mut self) -> Result<[u8; 48], CiError> {
        if let Some(d) = self.sha384 {
            return Ok(d);
        }
        let (digest, _) = pe_authenticode_digest(self.image, HashAlg::Sha384)?;
        let mut out = [0u8; 48];
        out.copy_from_slice(digest.as_bytes().get(..48).ok_or(CiError::MalformedPe)?);
        self.sha384 = Some(out);
        Ok(out)
    }

    fn sha512(&mut self) -> Result<[u8; 64], CiError> {
        if let Some(d) = self.sha512 {
            return Ok(d);
        }
        let (digest, _) = pe_authenticode_digest(self.image, HashAlg::Sha512)?;
        let mut out = [0u8; 64];
        out.copy_from_slice(digest.as_bytes().get(..64).ok_or(CiError::MalformedPe)?);
        self.sha512 = Some(out);
        Ok(out)
    }

    fn digest(&mut self, alg: HashAlg) -> Result<Digest, CiError> {
        let mut buf = [0u8; 64];
        match alg {
            HashAlg::Sha256 => {
                if let Some(dst) = buf.get_mut(..32) {
                    dst.copy_from_slice(&self.sha256);
                }
                Ok(Digest { alg, buf, len: 32 })
            }
            HashAlg::Sha384 => {
                let d = self.sha384()?;
                if let Some(dst) = buf.get_mut(..48) {
                    dst.copy_from_slice(&d);
                }
                Ok(Digest { alg, buf, len: 48 })
            }
            HashAlg::Sha512 => {
                let d = self.sha512()?;
                buf.copy_from_slice(&d);
                Ok(Digest { alg, buf, len: 64 })
            }
        }
    }
}

fn dbx_revokes_image(dbx: &[u8], cache: &mut PeDigestCache<'_>) -> Result<bool, CiError> {
    let mut revoked = false;
    for_each_efi_sig(dbx, |entry| {
        let hit = match entry {
            EfiSigEntry::Sha256(h) => ct_eq(h, &cache.sha256),
            EfiSigEntry::Sha384(h) => ct_eq(h, &cache.sha384()?),
            EfiSigEntry::Sha512(h) => ct_eq(h, &cache.sha512()?),
            EfiSigEntry::X509(_)
            | EfiSigEntry::X509TbsSha256(_)
            | EfiSigEntry::X509TbsSha384(_)
            | EfiSigEntry::X509TbsSha512(_) => false,
        };
        if hit {
            revoked = true;
            return Ok(true);
        }
        Ok(false)
    })?;
    Ok(revoked)
}

fn dbx_revokes_cert(dbx: &[u8], cert: &X509Cert<'_>) -> Result<bool, CiError> {
    if dbx.is_empty() {
        return Ok(false);
    }
    let mut cert_sha256: Option<[u8; 32]> = None;
    let mut cert_sha384: Option<[u8; 48]> = None;
    let mut cert_sha512: Option<[u8; 64]> = None;
    let mut tbs_sha256: Option<[u8; 32]> = None;
    let mut tbs_sha384: Option<[u8; 48]> = None;
    let mut tbs_sha512: Option<[u8; 64]> = None;
    let mut revoked = false;
    for_each_efi_sig(dbx, |entry| {
        let hit = match entry {
            EfiSigEntry::Sha256(h) => {
                let d = *cert_sha256.get_or_insert_with(|| sha256_bytes(cert.der));
                ct_eq(h, &d)
            }
            EfiSigEntry::Sha384(h) => {
                let d = *cert_sha384.get_or_insert_with(|| sha384_bytes(cert.der));
                ct_eq(h, &d)
            }
            EfiSigEntry::Sha512(h) => {
                let d = *cert_sha512.get_or_insert_with(|| sha512_bytes(cert.der));
                ct_eq(h, &d)
            }
            EfiSigEntry::X509(der) => der == cert.der,
            EfiSigEntry::X509TbsSha256(h) => {
                let d = *tbs_sha256.get_or_insert_with(|| sha256_bytes(cert.tbs_raw));
                ct_eq(h, &d)
            }
            EfiSigEntry::X509TbsSha384(h) => {
                let d = *tbs_sha384.get_or_insert_with(|| sha384_bytes(cert.tbs_raw));
                ct_eq(h, &d)
            }
            EfiSigEntry::X509TbsSha512(h) => {
                let d = *tbs_sha512.get_or_insert_with(|| sha512_bytes(cert.tbs_raw));
                ct_eq(h, &d)
            }
        };
        if hit {
            revoked = true;
            return Ok(true);
        }
        Ok(false)
    })?;
    Ok(revoked)
}

fn db_allows_image(db: &[u8], cache: &mut PeDigestCache<'_>) -> Result<Option<HashAlg>, CiError> {
    let mut allowed = None;
    for_each_efi_sig(db, |entry| {
        let matched = match entry {
            EfiSigEntry::Sha256(h) if ct_eq(h, &cache.sha256) => Some(HashAlg::Sha256),
            EfiSigEntry::Sha384(h) if ct_eq(h, &cache.sha384()?) => Some(HashAlg::Sha384),
            EfiSigEntry::Sha512(h) if ct_eq(h, &cache.sha512()?) => Some(HashAlg::Sha512),
            _ => None,
        };
        if let Some(alg) = matched {
            allowed = Some(alg);
            return Ok(true);
        }
        Ok(false)
    })?;
    Ok(allowed)
}

fn ca_constraints_ok(ca: &X509Cert<'_>, intermediates_below: usize) -> bool {
    ca.is_ca
        && (!ca.has_key_usage || ca.ku_key_cert_sign)
        && (!ca.has_eku || ca.eku_code_signing)
        && ca
            .path_len
            .is_none_or(|limit| intermediates_below <= limit as usize)
}

/// Check if `leaf` is explicitly pinned by exact DER in UEFI `db`.
fn is_leaf_pinned_in_uefi_db(leaf: &X509Cert<'_>, store: &TrustStore<'_>) -> Result<bool, CiError> {
    let mut pinned = false;
    for_each_efi_sig(store.uefi_db, |entry| {
        if let EfiSigEntry::X509(der) = entry
            && der == leaf.der
        {
            pinned = true;
            return Ok(true);
        }
        Ok(false)
    })?;
    Ok(pinned)
}

/// Check if `cert` (already past leaf constraints) matches or is signed by a
/// trusted CA anchor allowed under `policy`.
///
/// Under [`CiPolicy::Strict`] (kernel-mode drivers), ONLY `store.builtin_roots`
/// are consulted and UEFI `dbx` cert revocations are NOT applied (preventing
/// KB5025885 BlackLotus PCA 2011 `dbx` entries from bricking inbox drivers).
/// Under [`CiPolicy::UefiSecureBoot`], both `store.builtin_roots` and UEFI `db`
/// X.509 anchors are consulted and full UEFI `dbx` cert revocation is enforced.
fn check_ca_anchors(
    cert: &X509Cert<'_>,
    intermediates_below: usize,
    store: &TrustStore<'_>,
    policy: CiPolicy,
    rsa_budget: &mut usize,
) -> Result<Option<VerifiedBy>, CiError> {
    let enforce_cert_dbx = matches!(policy, CiPolicy::UefiSecureBoot | CiPolicy::TestSigning);
    let mut check_anchor = |anchor_der: &[u8]| -> Result<bool, CiError> {
        let Ok(anchor) = parse_x509(anchor_der) else {
            return Ok(false);
        };
        // Exact DER match on an intermediate/root already stepped onto from a child.
        if intermediates_below > 0
            && cert.der == anchor.der
            && anchor.is_ca
            && (!anchor.has_eku || anchor.eku_code_signing)
        {
            if enforce_cert_dbx && dbx_revokes_cert(store.uefi_dbx, &anchor)? {
                return Err(CiError::Revoked);
            }
            return Ok(true);
        }
        // Cryptographically issued by a valid CA trust anchor.
        if ca_constraints_ok(&anchor, intermediates_below)
            && check_cert_issued_by_budgeted(cert, &anchor, rsa_budget)? == IssuerMatch::Matched
        {
            if enforce_cert_dbx && dbx_revokes_cert(store.uefi_dbx, &anchor)? {
                return Err(CiError::Revoked);
            }
            return Ok(true);
        }
        Ok(false)
    };

    for &root_der in store.builtin_roots {
        if check_anchor(root_der)? {
            return Ok(Some(VerifiedBy::MicrosoftRoot));
        }
    }
    if policy == CiPolicy::UefiSecureBoot {
        let mut matched = false;
        for_each_efi_sig(store.uefi_db, |entry| {
            if let EfiSigEntry::X509(der) = entry
                && check_anchor(der)?
            {
                matched = true;
                return Ok(true);
            }
            Ok(false)
        })?;
        if matched {
            return Ok(Some(VerifiedBy::UefiDbAnchor));
        }
    }
    Ok(None)
}

/// Bounded DFS over `bag` intermediates searching for a valid chain to a CA trust
/// anchor while enforcing `dbx` cert revocations when required by `policy`.
#[allow(clippy::too_many_arguments)]
fn dfs_cert_chain(
    current: &X509Cert<'_>,
    bag: &[Option<X509Cert<'_>>; MAX_BAG_CERTS],
    bag_len: usize,
    visited_mask: u16,
    depth: usize,
    store: &TrustStore<'_>,
    policy: CiPolicy,
    rsa_budget: &mut usize,
    saw_too_deep: &mut bool,
) -> Result<Option<VerifiedBy>, CiError> {
    if let Some(by) = check_ca_anchors(current, depth, store, policy, rsa_budget)? {
        return Ok(Some(by));
    }
    if depth >= MAX_CHAIN_DEPTH {
        *saw_too_deep = true;
        return Ok(None);
    }

    let enforce_cert_dbx = matches!(policy, CiPolicy::UefiSecureBoot | CiPolicy::TestSigning);
    let mut idx = 0usize;
    while idx < bag_len {
        let bit = 1u16
            .checked_shl(u32::try_from(idx).unwrap_or(16))
            .unwrap_or(0);
        if bit != 0
            && (visited_mask & bit) == 0
            && let Some(cand) = bag.get(idx).and_then(|o| *o)
            && cand.der != current.der
            && cand.subject_raw == current.issuer_raw
            && ca_constraints_ok(&cand, depth)
            && check_cert_issued_by_budgeted(current, &cand, rsa_budget)? == IssuerMatch::Matched
        {
            if enforce_cert_dbx && dbx_revokes_cert(store.uefi_dbx, &cand)? {
                return Err(CiError::Revoked);
            }
            if let Some(by) = dfs_cert_chain(
                &cand,
                bag,
                bag_len,
                visited_mask | bit,
                depth.wrapping_add(1),
                store,
                policy,
                rsa_budget,
                saw_too_deep,
            )? {
                return Ok(Some(by));
            }
        }
        idx = idx.wrapping_add(1);
    }
    Ok(None)
}

/// Even under `CiPolicy::TestSigning` (where a WDK test leaf may omit EKU or
/// set `CA:TRUE`), walk valid issuer chains in `bag` so `dbx` revocations on
/// intermediate/issuer certificates are still enforced.
fn check_test_signing_chain_dbx(
    current: &X509Cert<'_>,
    bag: &[Option<X509Cert<'_>>; MAX_BAG_CERTS],
    bag_len: usize,
    visited_mask: u16,
    depth: usize,
    dbx: &[u8],
    rsa_budget: &mut usize,
) -> Result<(), CiError> {
    if dbx.is_empty() || depth >= MAX_CHAIN_DEPTH {
        return Ok(());
    }
    let mut idx = 0usize;
    while idx < bag_len {
        let bit = 1u16
            .checked_shl(u32::try_from(idx).unwrap_or(16))
            .unwrap_or(0);
        if bit != 0
            && (visited_mask & bit) == 0
            && let Some(cand) = bag.get(idx).and_then(|o| *o)
            && cand.der != current.der
            && cand.subject_raw == current.issuer_raw
            && check_cert_issued_by_budgeted(current, &cand, rsa_budget)? == IssuerMatch::Matched
        {
            if dbx_revokes_cert(dbx, &cand)? {
                return Err(CiError::Revoked);
            }
            check_test_signing_chain_dbx(
                &cand,
                bag,
                bag_len,
                visited_mask | bit,
                depth.wrapping_add(1),
                dbx,
                rsa_budget,
            )?;
        }
        idx = idx.wrapping_add(1);
    }
    Ok(())
}

/// Verify an X.509 certificate chain starting at `leaf` using intermediates in
/// `bag` up to a trust anchor in `store`.
fn verify_cert_chain(
    leaf: &X509Cert<'_>,
    bag: &[Option<X509Cert<'_>>; MAX_BAG_CERTS],
    bag_len: usize,
    store: &TrustStore<'_>,
    policy: CiPolicy,
    rsa_budget: &mut usize,
) -> Result<VerifiedBy, CiError> {
    let enforce_cert_dbx = matches!(policy, CiPolicy::UefiSecureBoot | CiPolicy::TestSigning);
    if enforce_cert_dbx && dbx_revokes_cert(store.uefi_dbx, leaf)? {
        return Err(CiError::Revoked);
    }

    // Exact DER leaf pinning in UEFI `db` is allowed ONLY for UEFI Secure Boot images.
    if policy == CiPolicy::UefiSecureBoot && is_leaf_pinned_in_uefi_db(leaf, store)? {
        return Ok(VerifiedBy::UefiDbAnchor);
    }

    // Enforce leaf code-signing constraints BEFORE checking any CA anchors or
    // walking intermediates:
    // - `Strict` (kernel drivers): requires Windows System Component or WHQL EKU
    //   so ordinary user-mode `codeSigning` Microsoft certs cannot load in ring 0.
    // - `UefiSecureBoot`: accepts `id-kp-codeSigning`, Windows System, or WHQL EKU.
    // - `TestSigning`: permits WDK test / self-signed / `codeSigning`-only certs
    //   after PE hash, PKCS#7 RSA signature, and `dbx` chain checks pass.
    let eku_ok = match policy {
        CiPolicy::Strict => leaf.eku_kernel_driver,
        CiPolicy::UefiSecureBoot | CiPolicy::TestSigning => leaf.eku_code_signing,
    };
    let leaf_constraints_ok =
        !leaf.is_ca && (!leaf.has_key_usage || leaf.ku_digital_signature) && eku_ok;
    if !leaf_constraints_ok {
        return match policy {
            CiPolicy::Strict | CiPolicy::UefiSecureBoot => Err(CiError::UntrustedChain),
            CiPolicy::TestSigning => {
                check_test_signing_chain_dbx(leaf, bag, bag_len, 0, 0, store.uefi_dbx, rsa_budget)?;
                Ok(VerifiedBy::TestSigned)
            }
        };
    }

    let mut saw_too_deep = false;
    if let Some(by) = dfs_cert_chain(
        leaf,
        bag,
        bag_len,
        0,
        0,
        store,
        policy,
        rsa_budget,
        &mut saw_too_deep,
    )? {
        return Ok(by);
    }

    if saw_too_deep {
        return Err(CiError::ChainTooDeep);
    }

    match policy {
        CiPolicy::Strict | CiPolicy::UefiSecureBoot => Err(CiError::UntrustedChain),
        CiPolicy::TestSigning => Ok(VerifiedBy::TestSigned),
    }
}

// =========================================================================
// PKCS#7 SignedData + Authenticode SpcIndirectDataContent + Nested Sigs
// =========================================================================

fn parse_spc_indirect_data(content: &[u8]) -> Result<(HashAlg, &[u8]), CiError> {
    let mut r = DerReader::new(content, 0).map_err(|_| CiError::MalformedPkcs7)?;
    // SpcAttributeTypeAndOptionalValue ::= SEQUENCE { type OID(SPC_PE_IMAGE_DATAOBJ), value ANY OPTIONAL }
    let (_, mut data_seq) = r.read_sequence().map_err(|_| CiError::MalformedPkcs7)?;
    let data_oid = data_seq.read_oid().map_err(|_| CiError::MalformedPkcs7)?;
    if data_oid != OID_SPC_PE_IMAGE_DATA {
        return Err(CiError::MalformedPkcs7);
    }
    if !data_seq.is_empty() {
        let _ = data_seq.read_tlv().map_err(|_| CiError::MalformedPkcs7)?;
        data_seq.expect_end().map_err(|_| CiError::MalformedPkcs7)?;
    }
    // DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
    let (_, mut di) = r.read_sequence().map_err(|_| CiError::MalformedPkcs7)?;
    r.expect_end().map_err(|_| CiError::MalformedPkcs7)?;
    let (alg_oid, _) = di
        .read_algorithm_id()
        .map_err(|_| CiError::MalformedPkcs7)?;
    let digest = di
        .read_octet_string()
        .map_err(|_| CiError::MalformedPkcs7)?;
    di.expect_end().map_err(|_| CiError::MalformedPkcs7)?;
    let alg = HashAlg::from_digest_oid(alg_oid).ok_or(CiError::UnsupportedAlgorithm)?;
    if digest.len() != alg.digest_len() {
        return Err(CiError::MalformedPkcs7);
    }
    Ok((alg, digest))
}

fn verify_pkcs7_signed_data(
    cache: &mut PeDigestCache<'_>,
    pkcs7_bytes: &[u8],
    store: &TrustStore<'_>,
    policy: CiPolicy,
    nested_depth: usize,
    sig_budget: &mut usize,
    rsa_budget: &mut usize,
) -> Result<(VerifiedBy, HashAlg), CiError> {
    if nested_depth > MAX_NESTED_DEPTH {
        return Err(CiError::MalformedPkcs7);
    }
    consume_budget(sig_budget, CiError::MalformedPkcs7)?;

    let mut top = DerReader::new(pkcs7_bytes, 0).map_err(|_| CiError::MalformedPkcs7)?;
    let (_, mut ci) = top.read_sequence().map_err(|_| CiError::MalformedPkcs7)?;
    // WIN_CERTIFICATE pads PKCS#7 to 8-byte alignment with trailing 0x00 bytes.
    let trailing = pkcs7_bytes.get(top.pos..).unwrap_or(&[]);
    if trailing.len() > 7 || trailing.iter().any(|&b| b != 0) {
        return Err(CiError::MalformedPkcs7);
    }

    let ct_oid = ci.read_oid().map_err(|_| CiError::MalformedPkcs7)?;
    if ct_oid != OID_PKCS7_SIGNED_DATA {
        return Err(CiError::MalformedPkcs7);
    }
    let sd_wrap = ci.read_tag(0xa0).map_err(|_| CiError::MalformedPkcs7)?;
    ci.expect_end().map_err(|_| CiError::MalformedPkcs7)?;

    let mut sd_r = ci
        .child(sd_wrap.value)
        .map_err(|_| CiError::MalformedPkcs7)?;
    let (_, mut sd) = sd_r.read_sequence().map_err(|_| CiError::MalformedPkcs7)?;
    sd_r.expect_end().map_err(|_| CiError::MalformedPkcs7)?;

    // version INTEGER (1)
    let _ver = sd.read_small_uint().map_err(|_| CiError::MalformedPkcs7)?;
    // digestAlgorithms SET OF AlgorithmIdentifier
    let (_, _) = sd.read_set().map_err(|_| CiError::MalformedPkcs7)?;

    // contentInfo SEQUENCE { contentType OID(SpcIndirectData), content [0] EXPLICIT SEQUENCE }
    let (_, mut eci) = sd.read_sequence().map_err(|_| CiError::MalformedPkcs7)?;
    let eci_oid = eci.read_oid().map_err(|_| CiError::MalformedPkcs7)?;
    if eci_oid != OID_SPC_INDIRECT_DATA {
        return Err(CiError::MalformedPkcs7);
    }
    let eci_wrap = eci.read_tag(0xa0).map_err(|_| CiError::MalformedPkcs7)?;
    eci.expect_end().map_err(|_| CiError::MalformedPkcs7)?;
    let mut spc_r = eci
        .child(eci_wrap.value)
        .map_err(|_| CiError::MalformedPkcs7)?;
    let (spc_tlv, _) = spc_r.read_sequence().map_err(|_| CiError::MalformedPkcs7)?;
    spc_r.expect_end().map_err(|_| CiError::MalformedPkcs7)?;

    // Optional [0] IMPLICIT certificates.
    let mut bag: [Option<X509Cert<'_>>; MAX_BAG_CERTS] = [None; MAX_BAG_CERTS];
    let mut bag_len = 0usize;
    if sd.peek_tag() == Some(0xa0) {
        let certs_tlv = sd.read_tag(0xa0).map_err(|_| CiError::MalformedPkcs7)?;
        let mut cr = sd
            .child(certs_tlv.value)
            .map_err(|_| CiError::MalformedPkcs7)?;
        while !cr.is_empty() {
            let cert_tlv = cr.read_tlv().map_err(|_| CiError::MalformedPkcs7)?;
            if cert_tlv.tag == TAG_SEQUENCE
                && bag_len < MAX_BAG_CERTS
                && let Ok(parsed) = parse_x509(cert_tlv.raw)
                && let Some(slot) = bag.get_mut(bag_len)
            {
                *slot = Some(parsed);
                bag_len = bag_len.wrapping_add(1);
            }
        }
    }

    // Optional [1] IMPLICIT crls (skip).
    if sd.peek_tag() == Some(0xa1) {
        let _ = sd.read_tag(0xa1).map_err(|_| CiError::MalformedPkcs7)?;
    }

    // signerInfos SET OF SignerInfo
    let (_, mut signers) = sd.read_set().map_err(|_| CiError::MalformedPkcs7)?;
    sd.expect_end().map_err(|_| CiError::MalformedPkcs7)?;

    // First verify the primary SpcIndirectDataContent digest (if supported hash).
    let primary_spc = parse_spc_indirect_data(spc_tlv.value);

    let mut last_err = CiError::MalformedPkcs7;
    let mut signer_count = 0usize;
    while !signers.is_empty() && signer_count < MAX_SIGNERS {
        signer_count = signer_count.wrapping_add(1);
        let (_, mut si) = signers
            .read_sequence()
            .map_err(|_| CiError::MalformedPkcs7)?;

        // version INTEGER
        let _si_ver = si.read_small_uint().map_err(|_| CiError::MalformedPkcs7)?;
        // issuerAndSerialNumber SEQUENCE { issuer, serialNumber }
        let (_, mut ias) = si.read_sequence().map_err(|_| CiError::MalformedPkcs7)?;
        let (si_issuer, _) = ias.read_sequence().map_err(|_| CiError::MalformedPkcs7)?;
        let si_serial = ias
            .read_tag(TAG_INTEGER)
            .map_err(|_| CiError::MalformedPkcs7)?
            .value;
        ias.expect_end().map_err(|_| CiError::MalformedPkcs7)?;

        // digestAlgorithm
        let (si_digest_oid, _) = si
            .read_algorithm_id()
            .map_err(|_| CiError::MalformedPkcs7)?;
        // Optional [0] IMPLICIT authenticatedAttributes
        let auth_attrs_tlv = if si.peek_tag() == Some(0xa0) {
            Some(si.read_tag(0xa0).map_err(|_| CiError::MalformedPkcs7)?)
        } else {
            None
        };
        // digestEncryptionAlgorithm
        let (enc_alg_oid, _) = si
            .read_algorithm_id()
            .map_err(|_| CiError::MalformedPkcs7)?;
        // encryptedDigest OCTET STRING
        let sig_bytes = si
            .read_octet_string()
            .map_err(|_| CiError::MalformedPkcs7)?;
        // Optional [1] IMPLICIT unauthenticatedAttributes (may carry nested SHA-256 signature)
        let unauth_attrs = if si.peek_tag() == Some(0xa1) {
            Some(si.read_tag(0xa1).map_err(|_| CiError::MalformedPkcs7)?)
        } else {
            None
        };
        si.expect_end().map_err(|_| CiError::MalformedPkcs7)?;

        // Attempt primary signer verification if hash & encryption algorithms are supported.
        let primary_res = (|| -> Result<(VerifiedBy, HashAlg), CiError> {
            let (spc_alg, spc_digest) = primary_spc?;
            let si_alg =
                HashAlg::from_digest_oid(si_digest_oid).ok_or(CiError::UnsupportedAlgorithm)?;
            if si_alg != spc_alg {
                return Err(CiError::DigestMismatch);
            }
            if enc_alg_oid != OID_RSA_ENCRYPTION
                && HashAlg::from_rsa_sig_oid(enc_alg_oid) != Some(si_alg)
            {
                return Err(CiError::UnsupportedAlgorithm);
            }

            // Compare cached PE Authenticode digest with SpcIndirectDataContent.
            let pe_digest = cache.digest(spc_alg)?;
            if !ct_eq(pe_digest.as_bytes(), spc_digest) {
                return Err(CiError::DigestMismatch);
            }

            // Match SignerInfo issuer+serial to a certificate in the bag.
            let mut signer_cert = None;
            let mut bi = 0usize;
            while bi < bag_len {
                if let Some(c) = bag.get(bi).and_then(|o| *o)
                    && c.issuer_raw == si_issuer.raw
                    && c.serial == si_serial
                {
                    signer_cert = Some(c);
                    break;
                }
                bi = bi.wrapping_add(1);
            }
            let leaf = signer_cert.ok_or(CiError::UntrustedChain)?;
            let leaf_key = leaf.rsa_key.ok_or(CiError::UnsupportedAlgorithm)?;

            // Compute signed digest (authenticatedAttributes SET if present, else spc content).
            let signed_digest = if let Some(attrs) = auth_attrs_tlv {
                let mut ar = si.child(attrs.value).map_err(|_| CiError::MalformedPkcs7)?;
                let mut saw_ct = false;
                let mut saw_md = false;
                let spc_content_hash = hash_one(si_alg, spc_tlv.value);
                while !ar.is_empty() {
                    let (_, mut attr) = ar.read_sequence().map_err(|_| CiError::MalformedPkcs7)?;
                    let attr_oid = attr.read_oid().map_err(|_| CiError::MalformedPkcs7)?;
                    let (_, mut vals) = attr.read_set().map_err(|_| CiError::MalformedPkcs7)?;
                    attr.expect_end().map_err(|_| CiError::MalformedPkcs7)?;
                    if attr_oid == OID_CONTENT_TYPE {
                        if saw_ct {
                            return Err(CiError::MalformedPkcs7);
                        }
                        let ct = vals.read_oid().map_err(|_| CiError::MalformedPkcs7)?;
                        vals.expect_end().map_err(|_| CiError::MalformedPkcs7)?;
                        if ct != OID_SPC_INDIRECT_DATA {
                            return Err(CiError::MalformedPkcs7);
                        }
                        saw_ct = true;
                    } else if attr_oid == OID_MESSAGE_DIGEST {
                        if saw_md {
                            return Err(CiError::MalformedPkcs7);
                        }
                        let md = vals
                            .read_octet_string()
                            .map_err(|_| CiError::MalformedPkcs7)?;
                        vals.expect_end().map_err(|_| CiError::MalformedPkcs7)?;
                        if !ct_eq(md, spc_content_hash.as_bytes()) {
                            return Err(CiError::DigestMismatch);
                        }
                        saw_md = true;
                    }
                }
                if !saw_ct || !saw_md {
                    return Err(CiError::MalformedPkcs7);
                }
                // Re-tag implicit `[0]` (0xA0) as `SET` (0x31) without copying.
                let mut h = Hasher::new(si_alg);
                h.update(&[TAG_SET]);
                h.update(attrs.raw.get(1..).ok_or(CiError::MalformedPkcs7)?);
                h.finalize()
            } else {
                hash_one(si_alg, spc_tlv.value)
            };

            consume_budget(rsa_budget, CiError::BudgetExceeded)?;
            rsa_verify_pkcs1v15(
                leaf_key.modulus,
                leaf_key.exponent,
                si_alg,
                signed_digest.as_bytes(),
                sig_bytes,
            )?;

            let by = verify_cert_chain(&leaf, &bag, bag_len, store, policy, rsa_budget)?;
            Ok((by, si_alg))
        })();

        match primary_res {
            Ok(verified) => return Ok(verified),
            Err(e @ (CiError::Revoked | CiError::BudgetExceeded)) => return Err(e),
            Err(err) => {
                last_err = err;
            }
        }

        // Check nested signatures (`1.3.6.1.4.1.311.2.4.1`, e.g. SHA-1 primary + SHA-256 nested).
        if let Some(unauth) = unauth_attrs {
            let mut ur = si
                .child(unauth.value)
                .map_err(|_| CiError::MalformedPkcs7)?;
            while !ur.is_empty() {
                let (_, mut attr) = ur.read_sequence().map_err(|_| CiError::MalformedPkcs7)?;
                let attr_oid = attr.read_oid().map_err(|_| CiError::MalformedPkcs7)?;
                let (_, mut vals) = attr.read_set().map_err(|_| CiError::MalformedPkcs7)?;
                attr.expect_end().map_err(|_| CiError::MalformedPkcs7)?;
                if attr_oid == OID_SPC_NESTED_SIGNATURE {
                    while !vals.is_empty() {
                        let nested_tlv = vals.read_tlv().map_err(|_| CiError::MalformedPkcs7)?;
                        match verify_pkcs7_signed_data(
                            cache,
                            nested_tlv.raw,
                            store,
                            policy,
                            nested_depth.wrapping_add(1),
                            sig_budget,
                            rsa_budget,
                        ) {
                            Ok(v) => return Ok(v),
                            Err(e @ (CiError::Revoked | CiError::BudgetExceeded)) => {
                                return Err(e);
                            }
                            Err(err) => last_err = err,
                        }
                    }
                }
            }
        }
    }

    Err(last_err)
}

// =========================================================================
// Top-level PE Code Integrity Verification Entry Point
// =========================================================================

/// Verify a PE image against `store` under `policy`.
///
/// Order of checks (UEFI Spec §32.5.3.3 / Windows Code Integrity):
/// 1. Compute Authenticode SHA-256 digest and validate PE structure.
/// 2. Check UEFI `dbx` for image-hash revocation (`EFI_CERT_SHA256_GUID` /
///    `SHA384` / `SHA512`) — revocation always wins over `db` and signatures.
/// 3. If an embedded PE Certificate Table is present, validate the entire table
///    end-to-end (rejecting non-zero padding or trailing unhashed bytes) and
///    verify every `WIN_CERT_TYPE_PKCS_SIGNED_DATA` entry (including nested
///    SHA-256 signatures and certificate-chain `dbx` revocation checks).
/// 4. If no trusted signature verified (or image is unsigned), check UEFI `db`
///    for an explicit image-hash allowlist match (`SHA256` / `SHA384` / `SHA512`).
pub fn verify_pe_image(
    image: &[u8],
    store: &TrustStore<'_>,
    policy: CiPolicy,
) -> Result<Verification, CiError> {
    let (sha256_digest, cert_table) = pe_authenticode_digest(image, HashAlg::Sha256)?;
    let pe_sha256 = sha256_digest.as_sha256().ok_or(CiError::MalformedPe)?;
    let mut cache = PeDigestCache::new(image, pe_sha256);

    // Revocation always takes precedence.
    if dbx_revokes_image(store.uefi_dbx, &mut cache)? {
        return Err(CiError::Revoked);
    }

    let mut verified: Option<(VerifiedBy, HashAlg)> = None;
    let mut sig_err: Option<CiError> = None;
    let mut sig_budget = MAX_SIG_EVALS;
    let mut rsa_budget = MAX_RSA_OPS;
    if let Some(table) = cert_table {
        let mut off = 0usize;
        let mut seen = 0usize;
        while off < table.len() {
            if seen >= MAX_WIN_CERTS {
                return Err(CiError::MalformedPe);
            }
            let hdr_end = off.checked_add(8).ok_or(CiError::MalformedPe)?;
            if hdr_end > table.len() {
                return Err(CiError::MalformedPe);
            }
            let dw_len = usize::try_from(read_u32_le(table, off).ok_or(CiError::MalformedPe)?)
                .map_err(|_| CiError::MalformedPe)?;
            let w_rev = read_u16_le(table, off.checked_add(4).ok_or(CiError::MalformedPe)?)
                .ok_or(CiError::MalformedPe)?;
            let w_type = read_u16_le(table, off.checked_add(6).ok_or(CiError::MalformedPe)?)
                .ok_or(CiError::MalformedPe)?;
            let entry_end = off.checked_add(dw_len).ok_or(CiError::MalformedPe)?;
            if dw_len < 8 || entry_end > table.len() {
                return Err(CiError::MalformedPe);
            }
            // Validate 8-byte alignment padding between `entry_end` and the next
            // entry (or EOF): only zero bytes are allowed (blocks CVE-2013-3900
            // trailing-byte smuggling inside the unhashed certificate table).
            let aligned = dw_len
                .checked_add(7)
                .map(|v| v & !7)
                .ok_or(CiError::MalformedPe)?;
            let next_off = off.checked_add(aligned).ok_or(CiError::MalformedPe)?;
            let pad_end = next_off.min(table.len());
            let pad = table.get(entry_end..pad_end).ok_or(CiError::MalformedPe)?;
            if pad.iter().any(|&b| b != 0) {
                return Err(CiError::MalformedPe);
            }
            if w_rev == 0x0200 && w_type == 0x0002 {
                let pkcs7 = table.get(hdr_end..entry_end).ok_or(CiError::MalformedPe)?;
                match verify_pkcs7_signed_data(
                    &mut cache,
                    pkcs7,
                    store,
                    policy,
                    0,
                    &mut sig_budget,
                    &mut rsa_budget,
                ) {
                    Ok(v) => {
                        if verified.is_none() {
                            verified = Some(v);
                        }
                    }
                    Err(e @ (CiError::Revoked | CiError::BudgetExceeded)) => return Err(e),
                    Err(err) => sig_err = Some(err),
                }
            } else {
                return Err(CiError::MalformedPe);
            }
            off = pad_end;
            seen = seen.wrapping_add(1);
        }
    }

    if let Some((by, alg)) = verified {
        return Ok(Verification { by, pe_sha256, alg });
    }

    // Fallback: explicit UEFI `db` image hash match is consulted ONLY under
    // `CiPolicy::UefiSecureBoot` (never for ring-0 kernel drivers).
    if policy == CiPolicy::UefiSecureBoot
        && let Some(alg) = db_allows_image(store.uefi_db, &mut cache)?
    {
        return Ok(Verification {
            by: VerifiedBy::UefiDbHash,
            pe_sha256,
            alg,
        });
    }

    Err(sig_err.unwrap_or(CiError::Unsigned))
}

// =========================================================================
// Unit Tests
// =========================================================================

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn hex(bytes: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::new();
        for &b in bytes {
            write!(&mut s, "{b:02x}").unwrap();
        }
        s
    }

    fn build_efi_sig_list(guid: &[u8; 16], payloads: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for p in payloads {
            let sig_size = (16 + p.len()) as u32;
            let list_size = 28 + sig_size;
            out.extend_from_slice(guid);
            out.extend_from_slice(&list_size.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&sig_size.to_le_bytes());
            out.extend_from_slice(&[0x11u8; 16]); // SignatureOwner
            out.extend_from_slice(p);
        }
        out
    }

    #[test]
    fn fips_180_4_hash_vectors() {
        // SHA-256("") and SHA-256("abc")
        let mut h = Sha256::new();
        assert_eq!(
            hex(&h.clone().finalize()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        h.update(b"a");
        h.update(b"bc");
        assert_eq!(
            hex(&h.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // SHA-384("abc")
        let mut h384 = Sha512::new_384();
        h384.update(b"abc");
        assert_eq!(
            hex(&h384.finalize_384()),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );

        // SHA-512("abc")
        let mut h512 = Sha512::new_512();
        h512.update(b"abc");
        assert_eq!(
            hex(&h512.finalize_512()),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn builtin_microsoft_root_ca_2010_self_verifies() {
        let root = parse_x509(crate::lib::security::ci_roots::MS_ROOT_CA_2010_DER)
            .expect("parse MS Root 2010");
        assert!(root.is_ca);
        assert!(root.ku_key_cert_sign);
        assert_eq!(root.issuer_raw, root.subject_raw);
        let key = root.rsa_key.expect("RSA-4096 key");
        assert_eq!(key.modulus.len(), 512);
        assert_eq!(key.exponent, 65537);
        verify_cert_issued_by(&root, &root).expect("RSA-4096 self-signature must verify");

        // Flip 1 bit of the RSA signature -> must fail RSA verification.
        let mut bad_sig = crate::lib::security::ci_roots::MS_ROOT_CA_2010_DER.to_vec();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;
        let bad_cert = parse_x509(&bad_sig).expect("still valid DER");
        assert_eq!(
            verify_cert_issued_by(&bad_cert, &root),
            Err(CiError::SignatureInvalid)
        );

        // Flip 1 bit inside the RSA modulus in TBS (after issuer/subject) -> must fail RSA verification.
        let mut bad_tbs = crate::lib::security::ci_roots::MS_ROOT_CA_2010_DER.to_vec();
        bad_tbs[400] ^= 0x01;
        let bad_tbs_cert = parse_x509(&bad_tbs).expect("still valid DER");
        assert_eq!(
            verify_cert_issued_by(&bad_tbs_cert, &root),
            Err(CiError::SignatureInvalid)
        );
    }

    #[test]
    fn efi_signature_list_parsing_and_malformed_rejection() {
        let hash_a = [0xAAu8; 32];
        let hash_b = [0xBBu8; 32];
        let list = build_efi_sig_list(&EFI_CERT_SHA256_GUID, &[&hash_a, &hash_b]);
        assert_eq!(verify_efi_signature_list(&list), Ok(2));
        let pe = synthetic_pe32_plus();
        let mut cache_a = PeDigestCache::new(&pe, hash_a);
        assert_eq!(
            db_allows_image(&list, &mut cache_a).unwrap(),
            Some(HashAlg::Sha256)
        );
        let mut cache_b = PeDigestCache::new(&pe, hash_b);
        assert_eq!(
            db_allows_image(&list, &mut cache_b).unwrap(),
            Some(HashAlg::Sha256)
        );
        let mut cache_c = PeDigestCache::new(&pe, [0xCCu8; 32]);
        assert_eq!(db_allows_image(&list, &mut cache_c).unwrap(), None);

        // Truncated list rejected.
        assert_eq!(
            verify_efi_signature_list(&list[..list.len() - 1]),
            Err(CiError::MalformedSignatureList)
        );
        // Zero list_size rejected (prevents infinite loop).
        let zero_hdr = [0u8; 28];
        assert_eq!(
            verify_efi_signature_list(&zero_hdr),
            Err(CiError::MalformedSignatureList)
        );
    }

    #[test]
    fn strict_der_rejects_non_canonical_and_indefinite_lengths() {
        // Indefinite length (0x80) rejected.
        let mut r = DerReader::new(&[0x30, 0x80, 0x00, 0x00], 0).unwrap();
        assert_eq!(r.read_tlv().err(), Some(CiError::MalformedDer));
        // Non-minimal long-form length for 2 bytes (`0x81 0x02`) rejected.
        let mut r2 = DerReader::new(&[0x04, 0x81, 0x02, 0xaa, 0xbb], 0).unwrap();
        assert_eq!(r2.read_tlv().err(), Some(CiError::MalformedDer));
        // Leading zero in long-form length (`0x82 0x00 0x80`) rejected.
        let mut r3 = DerReader::new(&[0x04, 0x82, 0x00, 0x80], 0).unwrap();
        assert_eq!(r3.read_tlv().err(), Some(CiError::MalformedDer));
    }

    /// Build a minimal synthetic PE32+ image for unit testing unsigned/db/dbx paths.
    fn synthetic_pe32_plus() -> Vec<u8> {
        let mut pe = vec![0u8; 0x400];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        // NumberOfSections = 1, SizeOfOptionalHeader = 0xF0
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        // Optional header magic PE32+ (0x20b) at 0x98
        pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        // SizeOfHeaders = 0x200 at opt+60 (0x98+60 = 0xD4)
        pe[0xD4..0xD8].copy_from_slice(&0x200u32.to_le_bytes());
        // NumberOfRvaAndSizes = 16 at opt+108 (0x98+108 = 0x104)
        pe[0x104..0x108].copy_from_slice(&16u32.to_le_bytes());
        // Section 0 at 0x98 + 0xF0 = 0x188: SizeOfRawData = 0x200, PointerToRawData = 0x200
        pe[0x188 + 16..0x188 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x188 + 20..0x188 + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x200..0x204].copy_from_slice(&[0x90, 0x90, 0x90, 0xc3]);
        pe
    }

    #[test]
    fn unsigned_pe_rejected_unless_db_hash_and_dbx_wins() {
        let pe = synthetic_pe32_plus();
        let store = TrustStore::builtin_microsoft();
        assert_eq!(
            verify_pe_image(&pe, &store, CiPolicy::Strict),
            Err(CiError::Unsigned)
        );
        assert_eq!(
            verify_pe_image(&pe, &store, CiPolicy::TestSigning),
            Err(CiError::Unsigned)
        );

        let pe_hash = pe_authenticode_sha256(&pe).unwrap();
        // CheckSum field mutation must NOT change Authenticode digest.
        let mut pe_cksum = pe.clone();
        pe_cksum[0x98 + 64..0x98 + 68].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        assert_eq!(pe_authenticode_sha256(&pe_cksum).unwrap(), pe_hash);

        // UEFI `db` SHA-256 entry MUST NOT allow an unsigned PE under `Strict`
        // (kernel drivers cannot be allowlisted via UEFI `db`), MUST allow under
        // `UefiSecureBoot`, and `dbx` MUST override `db`.
        let db = build_efi_sig_list(&EFI_CERT_SHA256_GUID, &[&pe_hash]);
        let store_db = TrustStore {
            builtin_roots: &[],
            uefi_db: &db,
            uefi_dbx: &[],
        };
        assert_eq!(
            verify_pe_image(&pe, &store_db, CiPolicy::Strict),
            Err(CiError::Unsigned)
        );
        let v = verify_pe_image(&pe, &store_db, CiPolicy::UefiSecureBoot)
            .expect("db hash accepted under UefiSecureBoot");
        assert_eq!(v.by, VerifiedBy::UefiDbHash);
        assert_eq!(v.pe_sha256, pe_hash);

        // Revocation in `dbx` overrides `db`!
        let store_revoked = TrustStore {
            builtin_roots: &[],
            uefi_db: &db,
            uefi_dbx: &db,
        };
        assert_eq!(
            verify_pe_image(&pe, &store_revoked, CiPolicy::UefiSecureBoot),
            Err(CiError::Revoked)
        );
        assert_eq!(
            verify_pe_image(&pe, &store_revoked, CiPolicy::Strict),
            Err(CiError::Revoked)
        );
    }

    #[test]
    fn real_microsoft_signed_fixtures_verify_and_resist_tampering() {
        let root_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap();
        let fixtures = root_dir.join("target/fixtures");
        let acpi_path = fixtures.join("acpi.x64.sys");
        if !acpi_path.exists() {
            eprintln!("SKIP: no Windows driver fixtures (target/fixtures/acpi.x64.sys)");
            return;
        }

        let store = TrustStore::builtin_microsoft();

        // 1. Verify multiple real Microsoft-signed production inbox drivers.
        for name in [
            "acpi.x64.sys",
            "afd.x64.sys",
            "cng.x64.sys",
            "dxgmms1.x64.sys",
            "fastfat.x64.sys",
            "ntfs.x64.sys",
        ] {
            let p = fixtures.join(name);
            if !p.exists() {
                eprintln!("SKIP: missing Windows driver fixture (target/fixtures/{name})");
                continue;
            }
            let bytes = std::fs::read(&p).unwrap();
            let v = verify_pe_image(&bytes, &store, CiPolicy::Strict)
                .unwrap_or_else(|e| panic!("{name} failed strict CI: {e:?}"));
            assert_eq!(v.by, VerifiedBy::MicrosoftRoot, "{name}");
            assert_eq!(v.alg, HashAlg::Sha256, "{name}");
        }

        // 2. Tamper with 1 code byte in `acpi.x64.sys` -> MUST fail DigestMismatch!
        let mut tampered = std::fs::read(&acpi_path).unwrap();
        let code_off = 0x1000;
        tampered[code_off] ^= 0x01;
        assert_eq!(
            verify_pe_image(&tampered, &store, CiPolicy::Strict),
            Err(CiError::DigestMismatch)
        );
        assert_eq!(
            verify_pe_image(&tampered, &store, CiPolicy::TestSigning),
            Err(CiError::DigestMismatch)
        );

        // 3. Revoking `acpi.x64.sys` hash in `dbx` MUST reject even valid MS signature.
        let acpi = std::fs::read(&acpi_path).unwrap();
        let acpi_hash = pe_authenticode_sha256(&acpi).unwrap();
        let dbx_hash = build_efi_sig_list(&EFI_CERT_SHA256_GUID, &[&acpi_hash]);
        let store_revoked_hash = TrustStore {
            builtin_roots: store.builtin_roots,
            uefi_db: &[],
            uefi_dbx: &dbx_hash,
        };
        assert_eq!(
            verify_pe_image(&acpi, &store_revoked_hash, CiPolicy::Strict),
            Err(CiError::Revoked)
        );

        // 4. UEFI `dbx` X.509 TBS cert revocation revokes under `UefiSecureBoot`,
        //    but does NOT brick inbox Windows drivers under `Strict` (KB5025885
        //    BlackLotus PCA 2011 mitigation compatibility).
        let root_cert = parse_x509(crate::lib::security::ci_roots::MS_ROOT_CA_2010_DER).unwrap();
        let mut tbs_entry = [0u8; 48];
        tbs_entry[..32].copy_from_slice(&sha256_bytes(root_cert.tbs_raw));
        let dbx_tbs = build_efi_sig_list(&EFI_CERT_X509_SHA256_GUID, &[&tbs_entry]);
        let store_revoked_root = TrustStore {
            builtin_roots: store.builtin_roots,
            uefi_db: &[],
            uefi_dbx: &dbx_tbs,
        };
        assert_eq!(
            verify_pe_image(&acpi, &store_revoked_root, CiPolicy::UefiSecureBoot),
            Err(CiError::Revoked)
        );
        let v_strict = verify_pe_image(&acpi, &store_revoked_root, CiPolicy::Strict)
            .expect("kernel driver Strict policy must ignore firmware dbx cert revocations");
        assert_eq!(v_strict.by, VerifiedBy::MicrosoftRoot);

        // 5. WDK test-signed driver (`echo.x64.sys`) MUST fail Strict, pass TestSigning.
        let echo_path = fixtures.join("echo.x64.sys");
        if echo_path.exists() {
            let echo = std::fs::read(&echo_path).unwrap();
            assert_eq!(
                verify_pe_image(&echo, &store, CiPolicy::Strict),
                Err(CiError::UntrustedChain)
            );
            let v = verify_pe_image(&echo, &store, CiPolicy::TestSigning)
                .expect("echo.x64.sys should pass TestSigning");
            assert_eq!(v.by, VerifiedBy::TestSigned);
        } else {
            eprintln!("SKIP: missing WDK test fixture (target/fixtures/echo.x64.sys)");
        }

        // 6. Unsigned driver (`basicdisplay.x64.sys`) MUST fail both Strict and TestSigning.
        let unsigned_path = fixtures.join("basicdisplay.x64.sys");
        if unsigned_path.exists() {
            let unsigned = std::fs::read(&unsigned_path).unwrap();
            assert_eq!(
                verify_pe_image(&unsigned, &store, CiPolicy::Strict),
                Err(CiError::Unsigned)
            );
            assert_eq!(
                verify_pe_image(&unsigned, &store, CiPolicy::TestSigning),
                Err(CiError::Unsigned)
            );
        } else {
            eprintln!("SKIP: missing unsigned fixture (target/fixtures/basicdisplay.x64.sys)");
        }

        // 7. UEFI `db` X.509 anchor works under `UefiSecureBoot` (with empty
        //    `builtin_roots`) and is REJECTED under `Strict` (UEFI third-party
        //    CAs must never become ring-0 kernel driver trust anchors).
        let db_root = build_efi_sig_list(
            &EFI_CERT_X509_GUID,
            &[crate::lib::security::ci_roots::MS_ROOT_CA_2010_DER.as_slice()],
        );
        let store_uefi_only = TrustStore {
            builtin_roots: &[],
            uefi_db: &db_root,
            uefi_dbx: &[],
        };
        assert_eq!(
            verify_pe_image(&acpi, &store_uefi_only, CiPolicy::Strict),
            Err(CiError::UntrustedChain)
        );
        let v_db = verify_pe_image(&acpi, &store_uefi_only, CiPolicy::UefiSecureBoot)
            .expect("UEFI db X.509 root must verify acpi.x64.sys under UefiSecureBoot");
        assert_eq!(v_db.by, VerifiedBy::UefiDbAnchor);

        // 8. Empty trust store rejects even Microsoft-signed drivers in Strict mode.
        let empty_store = TrustStore {
            builtin_roots: &[],
            uefi_db: &[],
            uefi_dbx: &[],
        };
        assert_eq!(
            verify_pe_image(&acpi, &empty_store, CiPolicy::Strict),
            Err(CiError::UntrustedChain)
        );

        // 9. Trailing unhashed bytes or unrecognized WIN_CERTIFICATE after a valid
        //    signature MUST be rejected (CVE-2013-3900 smuggling defense).
        let e_lfanew = u32::from_le_bytes(acpi[0x3c..0x40].try_into().unwrap()) as usize;
        let opt_off = e_lfanew + 24;
        let magic = u16::from_le_bytes(acpi[opt_off..opt_off + 2].try_into().unwrap());
        let sec_dir_off = opt_off + if magic == 0x20b { 112 } else { 96 } + 32;
        let cert_size =
            u32::from_le_bytes(acpi[sec_dir_off + 4..sec_dir_off + 8].try_into().unwrap());

        let mut smuggled_pad = acpi.clone();
        smuggled_pad.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00]);
        smuggled_pad[sec_dir_off + 4..sec_dir_off + 8]
            .copy_from_slice(&(cert_size + 8).to_le_bytes());
        assert_eq!(
            verify_pe_image(&smuggled_pad, &store, CiPolicy::Strict),
            Err(CiError::MalformedPe)
        );

        let mut smuggled_entry = acpi.clone();
        // Append an unknown WIN_CERTIFICATE (dwLength=16, wRev=0x0200, wType=0x0009)
        smuggled_entry.extend_from_slice(&16u32.to_le_bytes());
        smuggled_entry.extend_from_slice(&0x0200u16.to_le_bytes());
        smuggled_entry.extend_from_slice(&0x0009u16.to_le_bytes());
        smuggled_entry.extend_from_slice(&[0u8; 8]);
        smuggled_entry[sec_dir_off + 4..sec_dir_off + 8]
            .copy_from_slice(&(cert_size + 16).to_le_bytes());
        assert_eq!(
            verify_pe_image(&smuggled_entry, &store, CiPolicy::Strict),
            Err(CiError::MalformedPe)
        );

        // 10. Revoking the MS Root CA 2010 TBS hash via SHA-384 and SHA-512 in `dbx`
        //     MUST reject under `UefiSecureBoot`!
        let mut tbs384_entry = [0u8; 64];
        tbs384_entry[..48].copy_from_slice(&sha384_bytes(root_cert.tbs_raw));
        let dbx_tbs384 = build_efi_sig_list(&EFI_CERT_X509_SHA384_GUID, &[&tbs384_entry]);
        let store_revoked_384 = TrustStore {
            builtin_roots: store.builtin_roots,
            uefi_db: &[],
            uefi_dbx: &dbx_tbs384,
        };
        assert_eq!(
            verify_pe_image(&acpi, &store_revoked_384, CiPolicy::UefiSecureBoot),
            Err(CiError::Revoked)
        );

        let mut tbs512_entry = [0u8; 80];
        tbs512_entry[..64].copy_from_slice(&sha512_bytes(root_cert.tbs_raw));
        let dbx_tbs512 = build_efi_sig_list(&EFI_CERT_X509_SHA512_GUID, &[&tbs512_entry]);
        let store_revoked_512 = TrustStore {
            builtin_roots: store.builtin_roots,
            uefi_db: &[],
            uefi_dbx: &dbx_tbs512,
        };
        assert_eq!(
            verify_pe_image(&acpi, &store_revoked_512, CiPolicy::UefiSecureBoot),
            Err(CiError::Revoked)
        );
    }

    /// Minimal DER TLV encoder for synthetic X.509 adversarial tests.
    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(tag);
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else if val.len() < 256 {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push((val.len() & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn build_synthetic_x509(outer_alg_param: Option<&[u8]>, unknown_ext_critical: bool) -> Vec<u8> {
        let alg_sha256_rsa_null = {
            let mut inner = der_tlv(TAG_OID, OID_SHA256_WITH_RSA);
            inner.extend_from_slice(&[TAG_NULL, 0x00]);
            der_tlv(TAG_SEQUENCE, &inner)
        };
        let outer_alg = if let Some(param) = outer_alg_param {
            let mut inner = der_tlv(TAG_OID, OID_SHA256_WITH_RSA);
            inner.extend_from_slice(param);
            der_tlv(TAG_SEQUENCE, &inner)
        } else {
            der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, OID_SHA256_WITH_RSA))
        };

        let mut tbs_body = Vec::new();
        // [0] EXPLICIT version v3 (2)
        tbs_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(TAG_INTEGER, &[0x02])));
        // serialNumber
        tbs_body.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
        // signature AlgorithmIdentifier (canonical NULL)
        tbs_body.extend_from_slice(&alg_sha256_rsa_null);
        // issuer & validity & subject
        let name = der_tlv(TAG_SEQUENCE, &[]);
        tbs_body.extend_from_slice(&name);
        let mut val_inner = der_tlv(0x17, b"260101000000Z");
        val_inner.extend_from_slice(&der_tlv(0x17, b"300101000000Z"));
        tbs_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &val_inner));
        tbs_body.extend_from_slice(&name);
        // subjectPublicKeyInfo (dummy non-RSA OID so key parsing is skipped)
        let mut spki = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, &[0x2a, 0x03]));
        spki.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00, 0x01]));
        tbs_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &spki));
        // [3] EXPLICIT extensions with unknown OID 2.999.1 (`88 37 01`)
        let mut ext_inner = der_tlv(TAG_OID, &[0x88, 0x37, 0x01]);
        if unknown_ext_critical {
            ext_inner.extend_from_slice(&der_tlv(TAG_BOOLEAN, &[0xff]));
        }
        ext_inner.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &[0x05, 0x00]));
        let exts = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_SEQUENCE, &ext_inner));
        tbs_body.extend_from_slice(&der_tlv(0xa3, &exts));

        let mut cert_body = der_tlv(TAG_SEQUENCE, &tbs_body);
        cert_body.extend_from_slice(&outer_alg);
        cert_body.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00, 0xaa]));
        der_tlv(TAG_SEQUENCE, &cert_body)
    }

    #[test]
    fn leaf_constraints_cannot_be_bypassed_by_direct_ca_anchor() {
        // MS Root CA 2010 is a CA cert (`is_ca == true`, no code-signing EKU)
        // directly issued by itself. Presenting it as a leaf against
        // `TrustStore::builtin_microsoft()` MUST fail Strict mode!
        let root = parse_x509(crate::lib::security::ci_roots::MS_ROOT_CA_2010_DER).unwrap();
        let store = TrustStore::builtin_microsoft();
        let bag = [None; MAX_BAG_CERTS];
        let mut rsa_budget = MAX_RSA_OPS;
        assert_eq!(
            verify_cert_chain(&root, &bag, 0, &store, CiPolicy::Strict, &mut rsa_budget),
            Err(CiError::UntrustedChain)
        );

        // Explicitly pinning the cert in UEFI `db` is rejected under `Strict`
        // (kernel drivers) and accepted as `UefiDbAnchor` under `UefiSecureBoot`
        // unless revoked in `dbx`.
        let db = build_efi_sig_list(
            &EFI_CERT_X509_GUID,
            &[crate::lib::security::ci_roots::MS_ROOT_CA_2010_DER.as_slice()],
        );
        let pinned_store = TrustStore {
            builtin_roots: &[],
            uefi_db: &db,
            uefi_dbx: &[],
        };
        assert_eq!(
            verify_cert_chain(
                &root,
                &bag,
                0,
                &pinned_store,
                CiPolicy::Strict,
                &mut rsa_budget
            ),
            Err(CiError::UntrustedChain)
        );
        assert_eq!(
            verify_cert_chain(
                &root,
                &bag,
                0,
                &pinned_store,
                CiPolicy::UefiSecureBoot,
                &mut rsa_budget
            ),
            Ok(VerifiedBy::UefiDbAnchor)
        );
        let revoked_store = TrustStore {
            builtin_roots: &[],
            uefi_db: &db,
            uefi_dbx: &db,
        };
        assert_eq!(
            verify_cert_chain(
                &root,
                &bag,
                0,
                &revoked_store,
                CiPolicy::UefiSecureBoot,
                &mut rsa_budget
            ),
            Err(CiError::Revoked)
        );
    }

    #[test]
    fn strict_rejects_code_signing_only_eku_and_budget_exhaustion_is_hard_error() {
        // Synthetic leaf with ONLY `id-kp-codeSigning` (no Windows System / WHQL EKU):
        // must fail `Strict` even if RSA budget is ample, while `UefiSecureBoot`
        // proceeds past leaf constraints to anchor check.
        let leaf_der = build_synthetic_x509(Some(&[TAG_NULL, 0x00]), false);
        let mut leaf = parse_x509(&leaf_der).unwrap();
        leaf.has_eku = true;
        leaf.eku_code_signing = true;
        leaf.eku_kernel_driver = false;
        let store = TrustStore::builtin_microsoft();
        let bag = [None; MAX_BAG_CERTS];
        let mut budget = MAX_RSA_OPS;
        assert_eq!(
            verify_cert_chain(&leaf, &bag, 0, &store, CiPolicy::Strict, &mut budget),
            Err(CiError::UntrustedChain)
        );

        // Exhausted RSA budget on a subject-matching candidate MUST return
        // `BudgetExceeded` (never silently treated as non-match / `TestSigned`!).
        let root = parse_x509(crate::lib::security::ci_roots::MS_ROOT_CA_2010_DER).unwrap();
        let mut fake_child = root;
        fake_child.der = &leaf_der; // distinct DER, same issuer_raw == root.subject_raw
        let mut bag_with_root = [None; MAX_BAG_CERTS];
        bag_with_root[0] = Some(root);
        let mut zero_budget = 0usize;
        let dbx_dummy = build_efi_sig_list(&EFI_CERT_SHA256_GUID, &[&[0x11u8; 32]]);
        let test_store = TrustStore {
            builtin_roots: &[],
            uefi_db: &[],
            uefi_dbx: &dbx_dummy,
        };
        assert_eq!(
            verify_cert_chain(
                &fake_child,
                &bag_with_root,
                1,
                &test_store,
                CiPolicy::TestSigning,
                &mut zero_budget
            ),
            Err(CiError::BudgetExceeded)
        );
    }

    #[test]
    fn spc_indirect_data_requires_pe_image_data_oid() {
        let digest = [0x22u8; 32];
        let build_spc = |data_oid: &[u8]| -> Vec<u8> {
            let attr = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, data_oid));
            let mut alg = der_tlv(TAG_OID, OID_SHA256);
            alg.extend_from_slice(&[TAG_NULL, 0x00]);
            let mut di = der_tlv(TAG_SEQUENCE, &alg);
            di.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &digest));
            let mut body = attr;
            body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &di));
            body
        };
        let good = build_spc(OID_SPC_PE_IMAGE_DATA);
        assert_eq!(
            parse_spc_indirect_data(&good),
            Ok((HashAlg::Sha256, digest.as_slice()))
        );
        // Wrong SIP type OID (e.g. `1.3.6.1.4.1.311.2.1.25` SpcCabImageData) rejected!
        let bad = build_spc(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x19]);
        assert_eq!(parse_spc_indirect_data(&bad), Err(CiError::MalformedPkcs7));
    }

    #[test]
    fn x509_rejects_non_canonical_der_defaults_and_duplicate_extensions() {
        let alg_sha256_rsa_null = {
            let mut inner = der_tlv(TAG_OID, OID_SHA256_WITH_RSA);
            inner.extend_from_slice(&[TAG_NULL, 0x00]);
            der_tlv(TAG_SEQUENCE, &inner)
        };
        let wrap_cert = |version_tlv: Option<Vec<u8>>, exts_items: &[Vec<u8>]| -> Vec<u8> {
            let mut tbs = Vec::new();
            if let Some(v) = version_tlv {
                tbs.extend_from_slice(&v);
            }
            tbs.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
            tbs.extend_from_slice(&alg_sha256_rsa_null);
            let name = der_tlv(TAG_SEQUENCE, &[]);
            tbs.extend_from_slice(&name);
            let mut val = der_tlv(0x17, b"260101000000Z");
            val.extend_from_slice(&der_tlv(0x17, b"300101000000Z"));
            tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &val));
            tbs.extend_from_slice(&name);
            let mut spki = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, &[0x2a, 0x03]));
            spki.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00, 0x01]));
            tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &spki));
            if !exts_items.is_empty() {
                let mut exts_body = Vec::new();
                for e in exts_items {
                    exts_body.extend_from_slice(e);
                }
                tbs.extend_from_slice(&der_tlv(0xa3, &der_tlv(TAG_SEQUENCE, &exts_body)));
            }
            let mut cert = der_tlv(TAG_SEQUENCE, &tbs);
            cert.extend_from_slice(&alg_sha256_rsa_null);
            cert.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00, 0xaa]));
            der_tlv(TAG_SEQUENCE, &cert)
        };
        let v3 = || Some(der_tlv(0xa0, &der_tlv(TAG_INTEGER, &[0x02])));

        // 1. Explicit version 0 (v1 is DEFAULT) -> rejected.
        let explicit_v1 = wrap_cert(Some(der_tlv(0xa0, &der_tlv(TAG_INTEGER, &[0x00]))), &[]);
        assert_eq!(parse_x509(&explicit_v1).err(), Some(CiError::MalformedX509));

        // 2. Explicit critical=FALSE on extension -> rejected.
        let mut ext_false_crit = der_tlv(TAG_OID, &[0x88, 0x37, 0x01]);
        ext_false_crit.extend_from_slice(&der_tlv(TAG_BOOLEAN, &[0x00]));
        ext_false_crit.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &[0x05, 0x00]));
        let c_false_crit = wrap_cert(v3(), &[der_tlv(TAG_SEQUENCE, &ext_false_crit)]);
        assert_eq!(
            parse_x509(&c_false_crit).err(),
            Some(CiError::MalformedX509)
        );

        // 3. Explicit BasicConstraints cA=FALSE -> rejected.
        let bc_false = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_BOOLEAN, &[0x00]));
        let mut ext_bc_false = der_tlv(TAG_OID, OID_EXT_BASIC_CONSTRAINTS);
        ext_bc_false.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &bc_false));
        let c_bc_false = wrap_cert(v3(), &[der_tlv(TAG_SEQUENCE, &ext_bc_false)]);
        assert_eq!(parse_x509(&c_bc_false).err(), Some(CiError::MalformedX509));

        // 4. BasicConstraints pathLenConstraint without cA=TRUE -> rejected.
        let bc_pl_no_ca = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_INTEGER, &[0x00]));
        let mut ext_bc_pl = der_tlv(TAG_OID, OID_EXT_BASIC_CONSTRAINTS);
        ext_bc_pl.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &bc_pl_no_ca));
        let c_bc_pl = wrap_cert(v3(), &[der_tlv(TAG_SEQUENCE, &ext_bc_pl)]);
        assert_eq!(parse_x509(&c_bc_pl).err(), Some(CiError::MalformedX509));

        // 5. Duplicate unrecognized extension OID -> rejected.
        let mut ext_u = der_tlv(TAG_OID, &[0x88, 0x37, 0x01]);
        ext_u.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &[0x05, 0x00]));
        let ext_u_seq = der_tlv(TAG_SEQUENCE, &ext_u);
        let c_dup = wrap_cert(v3(), &[ext_u_seq.clone(), ext_u_seq]);
        assert_eq!(parse_x509(&c_dup).err(), Some(CiError::MalformedX509));
    }

    #[test]
    fn x509_rejects_outer_alg_mutation_and_unknown_critical_extension() {
        // Canonical NULL matching inner + non-critical unknown ext -> parses cleanly.
        let good = build_synthetic_x509(Some(&[TAG_NULL, 0x00]), false);
        assert!(parse_x509(&good).is_ok());

        // Unknown critical extension -> MUST be rejected (RFC 5280 §4.2).
        let crit = build_synthetic_x509(Some(&[TAG_NULL, 0x00]), true);
        assert_eq!(parse_x509(&crit).err(), Some(CiError::MalformedX509));

        // Outer signatureAlgorithm omits NULL while inner has NULL -> MUST be rejected.
        let omitted_null = build_synthetic_x509(None, false);
        assert_eq!(
            parse_x509(&omitted_null).err(),
            Some(CiError::MalformedX509)
        );

        // Outer signatureAlgorithm carries non-NULL garbage parameter -> MUST be rejected.
        let bad_param = build_synthetic_x509(Some(&[TAG_OCTET_STRING, 0x00]), false);
        assert_eq!(parse_x509(&bad_param).err(), Some(CiError::MalformedX509));
    }

    #[test]
    fn uefi_db_and_dbx_support_sha384_and_sha512_entries() {
        let pe = synthetic_pe32_plus();
        let (d384, _) = pe_authenticode_digest(&pe, HashAlg::Sha384).unwrap();
        let (d512, _) = pe_authenticode_digest(&pe, HashAlg::Sha512).unwrap();

        // Allowlist via SHA-384, then revoke via SHA-384.
        let db384 = build_efi_sig_list(&EFI_CERT_SHA384_GUID, &[d384.as_bytes()]);
        let store384 = TrustStore {
            builtin_roots: &[],
            uefi_db: &db384,
            uefi_dbx: &[],
        };
        let v384 = verify_pe_image(&pe, &store384, CiPolicy::UefiSecureBoot).unwrap();
        assert_eq!(v384.by, VerifiedBy::UefiDbHash);
        assert_eq!(v384.alg, HashAlg::Sha384);

        let store384_rev = TrustStore {
            builtin_roots: &[],
            uefi_db: &db384,
            uefi_dbx: &db384,
        };
        assert_eq!(
            verify_pe_image(&pe, &store384_rev, CiPolicy::UefiSecureBoot),
            Err(CiError::Revoked)
        );

        // Allowlist via SHA-512, then revoke via SHA-512.
        let db512 = build_efi_sig_list(&EFI_CERT_SHA512_GUID, &[d512.as_bytes()]);
        let store512 = TrustStore {
            builtin_roots: &[],
            uefi_db: &db512,
            uefi_dbx: &[],
        };
        let v512 = verify_pe_image(&pe, &store512, CiPolicy::UefiSecureBoot).unwrap();
        assert_eq!(v512.by, VerifiedBy::UefiDbHash);
        assert_eq!(v512.alg, HashAlg::Sha512);

        let store512_rev = TrustStore {
            builtin_roots: &[],
            uefi_db: &db512,
            uefi_dbx: &db512,
        };
        assert_eq!(
            verify_pe_image(&pe, &store512_rev, CiPolicy::UefiSecureBoot),
            Err(CiError::Revoked)
        );
    }

    #[test]
    fn rsa_rejects_weak_keys_even_modulus_and_bad_exponents() {
        let digest = [0x42u8; 32];
        // 1024-bit key rejected (`KeyTooSmall`).
        let mut small_mod = [0xffu8; 128];
        small_mod[127] |= 1;
        assert_eq!(
            rsa_verify_pkcs1v15(&small_mod, 65537, HashAlg::Sha256, &digest, &small_mod),
            Err(CiError::KeyTooSmall)
        );
        // 2048-bit even modulus rejected (`MalformedX509`).
        let mut even_mod = [0x80u8; 256];
        even_mod[255] = 0x00;
        assert_eq!(
            rsa_verify_pkcs1v15(&even_mod, 65537, HashAlg::Sha256, &digest, &even_mod),
            Err(CiError::MalformedX509)
        );
        // Even exponent or exponent < 3 rejected (`SignatureInvalid`).
        let mut odd_mod = [0x80u8; 256];
        odd_mod[255] = 0x01;
        assert_eq!(
            rsa_verify_pkcs1v15(&odd_mod, 2, HashAlg::Sha256, &digest, &odd_mod),
            Err(CiError::SignatureInvalid)
        );
        assert_eq!(
            rsa_verify_pkcs1v15(&odd_mod, 1, HashAlg::Sha256, &digest, &odd_mod),
            Err(CiError::SignatureInvalid)
        );
        // Signature >= modulus rejected (`SignatureInvalid`).
        assert_eq!(
            rsa_verify_pkcs1v15(&odd_mod, 65537, HashAlg::Sha256, &digest, &odd_mod),
            Err(CiError::SignatureInvalid)
        );
    }

    #[test]
    fn fuzz_adversarial_corruption_never_panics() {
        // Exercise arbitrary truncated/corrupted inputs across all public entry points.
        let store = TrustStore::builtin_microsoft();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u8 = || -> u8 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 56) as u8
        };
        for len in [0usize, 1, 2, 16, 64, 128, 256, 512] {
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                *b = next_u8();
            }
            assert!(verify_pe_image(&buf, &store, CiPolicy::Strict).is_err());
            assert!(parse_x509(&buf).is_err());
            if !buf.is_empty() {
                assert!(verify_efi_signature_list(&buf).is_err());
            }
        }
    }

    #[test]
    fn hash_alg_dbx_cert_revocation_and_pe_cert_table_edge_cases() {
        // HashAlg helpers, OIDs, pkcs1_prefix, Digest::alg/as_sha256, PeDigestCache.
        assert_eq!(HashAlg::Sha256.digest_len(), 32);
        assert_eq!(HashAlg::Sha384.digest_len(), 48);
        assert_eq!(HashAlg::Sha512.digest_len(), 64);
        assert_eq!(HashAlg::Sha256.pkcs1_prefix().len(), 19);
        assert_eq!(HashAlg::Sha384.pkcs1_prefix().len(), 19);
        assert_eq!(HashAlg::Sha512.pkcs1_prefix().len(), 19);
        assert_eq!(HashAlg::from_digest_oid(OID_SHA256), Some(HashAlg::Sha256));
        assert_eq!(HashAlg::from_digest_oid(OID_SHA384), Some(HashAlg::Sha384));
        assert_eq!(HashAlg::from_digest_oid(OID_SHA512), Some(HashAlg::Sha512));
        assert_eq!(HashAlg::from_digest_oid(&[1, 2, 3]), None);
        assert_eq!(
            HashAlg::from_rsa_sig_oid(OID_SHA256_WITH_RSA),
            Some(HashAlg::Sha256)
        );
        assert_eq!(
            HashAlg::from_rsa_sig_oid(OID_SHA384_WITH_RSA),
            Some(HashAlg::Sha384)
        );
        assert_eq!(
            HashAlg::from_rsa_sig_oid(OID_SHA512_WITH_RSA),
            Some(HashAlg::Sha512)
        );
        assert_eq!(HashAlg::from_rsa_sig_oid(&[1, 2, 3]), None);

        let pe = synthetic_pe32_plus();
        let sha256 = pe_authenticode_sha256(&pe).unwrap();
        let mut cache = PeDigestCache::new(&pe, sha256);
        let d256 = cache.digest(HashAlg::Sha256).unwrap();
        assert_eq!(d256.alg(), HashAlg::Sha256);
        assert_eq!(d256.as_sha256(), Some(sha256));
        let d384 = cache.digest(HashAlg::Sha384).unwrap();
        assert_eq!(d384.alg(), HashAlg::Sha384);
        assert_eq!(d384.as_sha256(), None);
        let d512 = cache.digest(HashAlg::Sha512).unwrap();
        assert_eq!(d512.alg(), HashAlg::Sha512);
        assert_eq!(d512.as_sha256(), None);
        // Second calls hit the cache directly.
        assert_eq!(cache.digest(HashAlg::Sha384).unwrap(), d384);
        assert_eq!(cache.digest(HashAlg::Sha512).unwrap(), d512);

        // `dbx_revokes_cert`: all 7 EFI signature GUID variants + unknown GUID + bad TBS sizes.
        let cert = parse_x509(TrustStore::builtin_microsoft().builtin_roots[0]).unwrap();
        assert_eq!(dbx_revokes_cert(&[], &cert), Ok(false));
        let mut tbs256 = sha256_bytes(cert.tbs_raw).to_vec();
        tbs256.extend_from_slice(&[0u8; 16]);
        let mut tbs384 = sha384_bytes(cert.tbs_raw).to_vec();
        tbs384.extend_from_slice(&[0u8; 16]);
        let mut tbs512 = sha512_bytes(cert.tbs_raw).to_vec();
        tbs512.extend_from_slice(&[0u8; 16]);
        for (guid, payload) in [
            (EFI_CERT_SHA256_GUID, sha256_bytes(cert.der).to_vec()),
            (EFI_CERT_SHA384_GUID, sha384_bytes(cert.der).to_vec()),
            (EFI_CERT_SHA512_GUID, sha512_bytes(cert.der).to_vec()),
            (EFI_CERT_X509_GUID, cert.der.to_vec()),
            (EFI_CERT_X509_SHA256_GUID, tbs256),
            (EFI_CERT_X509_SHA384_GUID, tbs384),
            (EFI_CERT_X509_SHA512_GUID, tbs512),
        ] {
            let dbx = build_efi_sig_list(&guid, &[&payload]);
            assert_eq!(dbx_revokes_cert(&dbx, &cert), Ok(true));
        }
        // Unknown GUID is ignored cleanly; wrong-sized TBS payloads are rejected.
        let unknown_dbx = build_efi_sig_list(&[0xAAu8; 16], &[&[1, 2, 3, 4]]);
        assert_eq!(dbx_revokes_cert(&unknown_dbx, &cert), Ok(false));
        for bad_guid in [
            EFI_CERT_X509_SHA256_GUID,
            EFI_CERT_X509_SHA384_GUID,
            EFI_CERT_X509_SHA512_GUID,
        ] {
            let bad = build_efi_sig_list(&bad_guid, &[&[0u8; 8]]);
            assert_eq!(
                dbx_revokes_cert(&bad, &cert),
                Err(CiError::MalformedSignatureList)
            );
        }

        // PE32 (magic 0x10b), no security directory (`num_rva_and_sizes = 4`),
        // out-of-order sections (exercises insertion sort), and trailing overlay.
        let mut pe32 = vec![0u8; 0x600];
        pe32[0..2].copy_from_slice(b"MZ");
        pe32[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe32[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe32[0x84 + 2..0x84 + 4].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
        pe32[0x84 + 16..0x84 + 18].copy_from_slice(&0x80u16.to_le_bytes()); // opt_size = 128
        let opt = 0x84 + 20;
        pe32[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32
        pe32[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        pe32[opt + 92..opt + 96].copy_from_slice(&4u32.to_le_bytes()); // NumberOfRvaAndSizes = 4
        let sec = opt + 0x80;
        // Section 0 at raw_ptr = 0x300 (size 0x100), Section 1 at raw_ptr = 0x200 (size 0x100).
        pe32[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes());
        pe32[sec + 20..sec + 24].copy_from_slice(&0x300u32.to_le_bytes());
        pe32[sec + 40 + 16..sec + 40 + 20].copy_from_slice(&0x100u32.to_le_bytes());
        pe32[sec + 40 + 20..sec + 40 + 24].copy_from_slice(&0x200u32.to_le_bytes());
        // Extra overlay bytes [0x400..0x600] hashed at step 4.
        pe32[0x400..0x600].fill(0x5A);
        let (d_pe32, cert_tbl) = pe_authenticode_digest(&pe32, HashAlg::Sha256).unwrap();
        assert_eq!(d_pe32.alg(), HashAlg::Sha256);
        assert!(cert_tbl.is_none());

        // Overlapping sections rejected.
        let mut pe_overlap = pe32.clone();
        pe_overlap[sec + 40 + 16..sec + 40 + 20].copy_from_slice(&0x150u32.to_le_bytes());
        assert_eq!(
            pe_authenticode_digest(&pe_overlap, HashAlg::Sha256),
            Err(CiError::MalformedPe)
        );
        // Bad optional magic rejected.
        let mut pe_bad_magic = pe32.clone();
        pe_bad_magic[opt..opt + 2].copy_from_slice(&0x999u16.to_le_bytes());
        assert_eq!(
            pe_authenticode_digest(&pe_bad_magic, HashAlg::Sha256),
            Err(CiError::MalformedPe)
        );
        // Too many sections rejected.
        let mut pe_many = pe32.clone();
        pe_many[0x84 + 2..0x84 + 4].copy_from_slice(&((MAX_PE_SECTIONS + 1) as u16).to_le_bytes());
        assert_eq!(
            pe_authenticode_digest(&pe_many, HashAlg::Sha256),
            Err(CiError::MalformedPe)
        );

        // `verify_pe_image`: malformed WIN_CERTIFICATE entries (bad type, non-zero
        // padding smuggling, dw_len < 8, > MAX_WIN_CERTS).
        let attach_cert_table = |cert_table: &[u8]| -> Vec<u8> {
            let mut img = synthetic_pe32_plus();
            let cert_off = img.len() as u32;
            let cert_sz = cert_table.len() as u32;
            let opt_off = 0x80 + 4 + 20;
            let sec_dir_off = opt_off + 112 + 32;
            img[sec_dir_off..sec_dir_off + 4].copy_from_slice(&cert_off.to_le_bytes());
            img[sec_dir_off + 4..sec_dir_off + 8].copy_from_slice(&cert_sz.to_le_bytes());
            img.extend_from_slice(cert_table);
            img
        };
        let empty_store = TrustStore {
            builtin_roots: &[],
            uefi_db: &[],
            uefi_dbx: &[],
        };
        // Non-zero 8-byte alignment padding rejected.
        let mut bad_pad = vec![0u8; 16];
        bad_pad[0..4].copy_from_slice(&10u32.to_le_bytes());
        bad_pad[4..6].copy_from_slice(&0x0200u16.to_le_bytes());
        bad_pad[6..8].copy_from_slice(&0x0002u16.to_le_bytes());
        bad_pad[12] = 0xFF; // non-zero padding byte
        assert_eq!(
            verify_pe_image(&attach_cert_table(&bad_pad), &empty_store, CiPolicy::Strict),
            Err(CiError::MalformedPe)
        );
        // Unknown wCertificateType rejected.
        let mut bad_type = vec![0u8; 16];
        bad_type[0..4].copy_from_slice(&16u32.to_le_bytes());
        bad_type[4..6].copy_from_slice(&0x0200u16.to_le_bytes());
        bad_type[6..8].copy_from_slice(&0x0001u16.to_le_bytes()); // X.509 instead of PKCS#7
        assert_eq!(
            verify_pe_image(
                &attach_cert_table(&bad_type),
                &empty_store,
                CiPolicy::Strict
            ),
            Err(CiError::MalformedPe)
        );
        // dw_len < 8 rejected.
        let mut bad_len = vec![0u8; 8];
        bad_len[0..4].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(
            verify_pe_image(&attach_cert_table(&bad_len), &empty_store, CiPolicy::Strict),
            Err(CiError::MalformedPe)
        );
        // More than MAX_WIN_CERTS entries rejected.
        let mut many_certs = Vec::new();
        for _ in 0..=MAX_WIN_CERTS {
            let mut ent = [0u8; 8];
            ent[0..4].copy_from_slice(&8u32.to_le_bytes());
            ent[4..6].copy_from_slice(&0x0200u16.to_le_bytes());
            ent[6..8].copy_from_slice(&0x0002u16.to_le_bytes());
            many_certs.extend_from_slice(&ent);
        }
        assert_eq!(
            verify_pe_image(
                &attach_cert_table(&many_certs),
                &empty_store,
                CiPolicy::Strict
            ),
            Err(CiError::MalformedPe)
        );

        // `verify_pkcs7_signed_data` edge cases: nested depth overflow, trailing non-zero bytes,
        // wrong contentType OID, wrong eContentType OID, and `parse_spc_indirect_data` optional value
        // + bad digest length + unsupported digest OID.
        let mut sig_b = MAX_SIG_EVALS;
        let mut rsa_b = MAX_RSA_OPS;
        assert_eq!(
            verify_pkcs7_signed_data(
                &mut cache,
                &[],
                &empty_store,
                CiPolicy::Strict,
                MAX_NESTED_DEPTH + 1,
                &mut sig_b,
                &mut rsa_b,
            ),
            Err(CiError::MalformedPkcs7)
        );
        let mut trailing_nz = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, OID_PKCS7_SIGNED_DATA));
        trailing_nz.push(0x01);
        assert_eq!(
            verify_pkcs7_signed_data(
                &mut cache,
                &trailing_nz,
                &empty_store,
                CiPolicy::Strict,
                0,
                &mut sig_b,
                &mut rsa_b,
            ),
            Err(CiError::MalformedPkcs7)
        );
        let wrong_ct = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, OID_SHA256));
        assert_eq!(
            verify_pkcs7_signed_data(
                &mut cache,
                &wrong_ct,
                &empty_store,
                CiPolicy::Strict,
                0,
                &mut sig_b,
                &mut rsa_b,
            ),
            Err(CiError::MalformedPkcs7)
        );
        // `parse_spc_indirect_data` with optional value, bad digest len, and unsupported OID.
        let mut attr_with_val = der_tlv(TAG_OID, OID_SPC_PE_IMAGE_DATA);
        attr_with_val.extend_from_slice(&[TAG_NULL, 0x00]);
        let mut alg_bad = der_tlv(TAG_OID, &[0x2a, 0x01]);
        alg_bad.extend_from_slice(&[TAG_NULL, 0x00]);
        let mut di_bad_oid = der_tlv(TAG_SEQUENCE, &alg_bad);
        di_bad_oid.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &[0u8; 32]));
        let mut spc_bad_oid = der_tlv(TAG_SEQUENCE, &attr_with_val);
        spc_bad_oid.extend_from_slice(&der_tlv(TAG_SEQUENCE, &di_bad_oid));
        assert_eq!(
            parse_spc_indirect_data(&spc_bad_oid),
            Err(CiError::UnsupportedAlgorithm)
        );
        let mut alg_256 = der_tlv(TAG_OID, OID_SHA256);
        alg_256.extend_from_slice(&[TAG_NULL, 0x00]);
        let mut di_bad_len = der_tlv(TAG_SEQUENCE, &alg_256);
        di_bad_len.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &[0u8; 16]));
        let mut spc_bad_len = der_tlv(TAG_SEQUENCE, &attr_with_val);
        spc_bad_len.extend_from_slice(&der_tlv(TAG_SEQUENCE, &di_bad_len));
        assert_eq!(
            parse_spc_indirect_data(&spc_bad_len),
            Err(CiError::MalformedPkcs7)
        );
    }

    #[test]
    fn der_rsa_x509_and_pkcs7_edge_cases() {
        // DerReader edge cases.
        assert_eq!(
            DerReader::new(&[TAG_OID, 0x00], 0).unwrap().read_oid(),
            Err(CiError::MalformedDer)
        );
        assert_eq!(
            DerReader::new(&[TAG_INTEGER, 0x01, 0x80], 0)
                .unwrap()
                .read_positive_integer(),
            Err(CiError::MalformedDer)
        );
        assert_eq!(
            DerReader::new(&[TAG_INTEGER, 0x01, 0x00], 0)
                .unwrap()
                .read_positive_integer(),
            Ok(&[0x00][..])
        );
        assert_eq!(
            DerReader::new(&[TAG_INTEGER, 0x02, 0x00, 0x01], 0)
                .unwrap()
                .read_positive_integer(),
            Err(CiError::MalformedDer)
        );
        assert_eq!(
            DerReader::new(&[TAG_INTEGER, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9], 0)
                .unwrap()
                .read_small_uint(),
            Err(CiError::MalformedDer)
        );
        assert_eq!(
            DerReader::new(&[TAG_BIT_STRING, 0x01, 0x08], 0)
                .unwrap()
                .read_bit_string(),
            Err(CiError::MalformedDer)
        );
        assert_eq!(
            DerReader::new(&[TAG_BIT_STRING, 0x01, 0x01], 0)
                .unwrap()
                .read_bit_string(),
            Err(CiError::MalformedDer)
        );
        assert_eq!(
            DerReader::new(&[TAG_BIT_STRING, 0x02, 0x01, 0x01], 0)
                .unwrap()
                .read_bit_string(),
            Err(CiError::MalformedDer)
        );
        assert_eq!(
            DerReader::new(&[TAG_BIT_STRING, 0x02, 0x01, 0xFE], 0)
                .unwrap()
                .read_bit_string(),
            Ok((1, &[0xFE][..]))
        );
        assert_eq!(
            DerReader::new(&[TAG_BOOLEAN, 0x00], 0)
                .unwrap()
                .read_boolean(),
            Err(CiError::MalformedDer)
        );
        assert_eq!(
            DerReader::new(&[TAG_BOOLEAN, 0x01, 0x01], 0)
                .unwrap()
                .read_boolean(),
            Err(CiError::MalformedDer)
        );
        let non_empty_null_alg = {
            let mut body = der_tlv(TAG_OID, OID_RSA_ENCRYPTION);
            body.extend_from_slice(&der_tlv(TAG_NULL, &[0x00]));
            der_tlv(TAG_SEQUENCE, &body)
        };
        assert_eq!(
            DerReader::new(&non_empty_null_alg, 0)
                .unwrap()
                .read_algorithm_id(),
            Err(CiError::MalformedDer)
        );
        assert_eq!(
            DerReader::new(&non_empty_null_alg, 0)
                .unwrap()
                .read_spki_algorithm_oid(),
            Err(CiError::MalformedDer)
        );
        let non_rsa_spki = {
            let mut body = der_tlv(TAG_OID, &[0x2a, 0x03]);
            body.extend_from_slice(&der_tlv(TAG_OID, &[0x2a, 0x04]));
            der_tlv(TAG_SEQUENCE, &body)
        };
        assert_eq!(
            DerReader::new(&non_rsa_spki, 0)
                .unwrap()
                .read_spki_algorithm_oid(),
            Ok(&[0x2a, 0x03][..])
        );

        // `load_big_endian` and `rsa_verify_pkcs1v15` bounds errors.
        assert_eq!(load_big_endian(&[1], 0), Err(CiError::KeyTooSmall));
        assert_eq!(load_big_endian(&[1; 9], 1), Err(CiError::SignatureInvalid));
        let mut mod256 = [0x80u8; 256];
        mod256[255] = 1;
        assert_eq!(
            rsa_verify_pkcs1v15(&mod256, 65537, HashAlg::Sha256, &[0u8; 16], &mod256),
            Err(CiError::DigestMismatch)
        );
        let mut mod_big = [0x80u8; RSA_MAX_BYTES + 1];
        mod_big[RSA_MAX_BYTES] = 1;
        assert_eq!(
            rsa_verify_pkcs1v15(&mod_big, 65537, HashAlg::Sha256, &[0u8; 32], &mod_big),
            Err(CiError::UnsupportedAlgorithm)
        );
        assert_eq!(
            rsa_verify_pkcs1v15(&mod256, 65537, HashAlg::Sha256, &[0u8; 32], &[0u8; 16]),
            Err(CiError::SignatureInvalid)
        );

        // Synthetic X.509 edge cases: v1 (no version tag), ver > 2, empty serial,
        // sig_unused != 0, issuerUniqueID/subjectUniqueID, extensions on v1,
        // > MAX_X509_EXTS, BasicConstraints cA=TRUE + pathLenConstraint, RSA pk_unused != 0.
        let alg_sha256_rsa_null = {
            let mut inner = der_tlv(TAG_OID, OID_SHA256_WITH_RSA);
            inner.extend_from_slice(&[TAG_NULL, 0x00]);
            der_tlv(TAG_SEQUENCE, &inner)
        };
        let mk_cert = |ver: Option<u8>,
                       serial: &[u8],
                       spki_rsa: bool,
                       pk_unused: u8,
                       unique_ids: bool,
                       exts: &[Vec<u8>],
                       sig_unused: u8|
         -> Vec<u8> {
            let mut tbs = Vec::new();
            if let Some(v) = ver {
                tbs.extend_from_slice(&der_tlv(0xa0, &der_tlv(TAG_INTEGER, &[v])));
            }
            tbs.extend_from_slice(&der_tlv(TAG_INTEGER, serial));
            tbs.extend_from_slice(&alg_sha256_rsa_null);
            let name = der_tlv(TAG_SEQUENCE, &[]);
            tbs.extend_from_slice(&name);
            let mut val = der_tlv(0x17, b"260101000000Z");
            val.extend_from_slice(&der_tlv(0x17, b"300101000000Z"));
            tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &val));
            tbs.extend_from_slice(&name);
            let spki_alg = if spki_rsa {
                let mut inner = der_tlv(TAG_OID, OID_RSA_ENCRYPTION);
                inner.extend_from_slice(&[TAG_NULL, 0x00]);
                der_tlv(TAG_SEQUENCE, &inner)
            } else {
                der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, &[0x2a, 0x03]))
            };
            let mut spki = spki_alg;
            spki.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[pk_unused, 0x80]));
            tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &spki));
            if unique_ids {
                tbs.extend_from_slice(&der_tlv(0x81, &[0x00, 0x01]));
                tbs.extend_from_slice(&der_tlv(0x82, &[0x00, 0x02]));
            }
            if !exts.is_empty() {
                let mut body = Vec::new();
                for e in exts {
                    body.extend_from_slice(e);
                }
                tbs.extend_from_slice(&der_tlv(0xa3, &der_tlv(TAG_SEQUENCE, &body)));
            }
            let mut cert = der_tlv(TAG_SEQUENCE, &tbs);
            cert.extend_from_slice(&alg_sha256_rsa_null);
            cert.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[sig_unused, 0x80]));
            der_tlv(TAG_SEQUENCE, &cert)
        };
        // Valid v1 cert with unique IDs.
        let v1 = mk_cert(None, &[0x01], false, 0, true, &[], 0);
        let parsed_v1 = parse_x509(&v1).unwrap();
        assert!(!parsed_v1.is_ca);
        // Invalid sig_unused != 0, ver == 3, empty serial, RSA pk_unused != 0, v1 with extensions.
        assert_eq!(
            parse_x509(&mk_cert(None, &[0x01], false, 0, false, &[], 1)).err(),
            Some(CiError::MalformedX509)
        );
        assert_eq!(
            parse_x509(&mk_cert(Some(3), &[0x01], false, 0, false, &[], 0)).err(),
            Some(CiError::MalformedX509)
        );
        assert_eq!(
            parse_x509(&mk_cert(None, &[], false, 0, false, &[], 0)).err(),
            Some(CiError::MalformedX509)
        );
        assert_eq!(
            parse_x509(&mk_cert(None, &[0x01], true, 1, false, &[], 0)).err(),
            Some(CiError::MalformedX509)
        );
        let bc_ca_pl = {
            let mut bc_body = der_tlv(TAG_BOOLEAN, &[0xff]);
            bc_body.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x02]));
            let mut ext = der_tlv(TAG_OID, OID_EXT_BASIC_CONSTRAINTS);
            ext.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &der_tlv(TAG_SEQUENCE, &bc_body)));
            der_tlv(TAG_SEQUENCE, &ext)
        };
        assert_eq!(
            parse_x509(&mk_cert(
                None,
                &[0x01],
                false,
                0,
                false,
                core::slice::from_ref(&bc_ca_pl),
                0
            ))
            .err(),
            Some(CiError::MalformedX509)
        );
        // Valid v3 cert with BasicConstraints cA=TRUE + pathLenConstraint = 2.
        let v3_ca = mk_cert(Some(2), &[0x01], false, 0, false, &[bc_ca_pl], 0);
        let parsed_ca = parse_x509(&v3_ca).unwrap();
        assert!(parsed_ca.is_ca);
        assert_eq!(parsed_ca.path_len, Some(2));
        // Too many extensions (> MAX_X509_EXTS) -> MalformedX509.
        let many_exts: Vec<Vec<u8>> = (0..=MAX_X509_EXTS)
            .map(|i| {
                let mut ext = der_tlv(TAG_OID, &[0x88, 0x37, i as u8]);
                ext.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &[0x05, 0x00]));
                der_tlv(TAG_SEQUENCE, &ext)
            })
            .collect();
        assert_eq!(
            parse_x509(&mk_cert(Some(2), &[0x01], false, 0, false, &many_exts, 0)).err(),
            Some(CiError::MalformedX509)
        );

        // `verify_cert_issued_by` issuer mismatch + `check_test_signing_chain_dbx` +
        // `verify_cert_chain` TestSigning CA leaf & UefiSecureBoot pinned leaf.
        let root = parse_x509(TrustStore::builtin_microsoft().builtin_roots[0]).unwrap();
        assert_eq!(
            verify_cert_issued_by(&parsed_v1, &root),
            Err(CiError::UntrustedChain)
        );
        let mut bag = [None; MAX_BAG_CERTS];
        bag[0] = Some(root);
        let mut rsa_b = MAX_RSA_OPS;
        // Self-signed root pinned in UEFI db under UefiSecureBoot -> UefiDbAnchor.
        let db_pin = build_efi_sig_list(&EFI_CERT_X509_GUID, &[root.der]);
        let store_pin = TrustStore {
            builtin_roots: &[],
            uefi_db: &db_pin,
            uefi_dbx: &[],
        };
        assert_eq!(
            verify_cert_chain(
                &root,
                &bag,
                1,
                &store_pin,
                CiPolicy::UefiSecureBoot,
                &mut rsa_b
            ),
            Ok(VerifiedBy::UefiDbAnchor)
        );
        // CA leaf under TestSigning exercises `check_test_signing_chain_dbx`.
        let dbx_other = build_efi_sig_list(&EFI_CERT_SHA256_GUID, &[&[0x11u8; 32]]);
        let store_ts = TrustStore {
            builtin_roots: &[],
            uefi_db: &[],
            uefi_dbx: &dbx_other,
        };
        assert_eq!(
            verify_cert_chain(
                &parsed_ca,
                &bag,
                1,
                &store_ts,
                CiPolicy::TestSigning,
                &mut rsa_b
            ),
            Ok(VerifiedBy::TestSigned)
        );
        // `check_test_signing_chain_dbx` depth limit returns Ok(()).
        assert_eq!(
            check_test_signing_chain_dbx(
                &parsed_ca,
                &bag,
                1,
                0,
                MAX_CHAIN_DEPTH,
                &dbx_other,
                &mut rsa_b,
            ),
            Ok(())
        );

        // Synthetic PKCS#7 SignedData with optional CRL (`0xa1`), SignerInfo carrying
        // `unauthenticatedAttributes` (`0xa1`) with `OID_SPC_NESTED_SIGNATURE` -> exercises
        // CRL skip, SignerInfo mismatched-alg error, and nested signature traversal!
        let pe = synthetic_pe32_plus();
        let sha256 = pe_authenticode_sha256(&pe).unwrap();
        let mut cache = PeDigestCache::new(&pe, sha256);
        let spc_inner = {
            let attr = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, OID_SPC_PE_IMAGE_DATA));
            let mut alg = der_tlv(TAG_OID, OID_SHA256);
            alg.extend_from_slice(&[TAG_NULL, 0x00]);
            let mut di = der_tlv(TAG_SEQUENCE, &alg);
            di.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &sha256));
            let mut body = attr;
            body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &di));
            der_tlv(TAG_SEQUENCE, &body)
        };
        let build_p7 =
            |si_digest_oid: &[u8], enc_oid: &[u8], nested_payload: Option<&[u8]>| -> Vec<u8> {
                let mut sd = der_tlv(TAG_INTEGER, &[1]); // version = 1
                sd.extend_from_slice(&der_tlv(TAG_SET, &[])); // digestAlgorithms
                let mut eci = der_tlv(TAG_OID, OID_SPC_INDIRECT_DATA);
                eci.extend_from_slice(&der_tlv(0xa0, &spc_inner));
                sd.extend_from_slice(&der_tlv(TAG_SEQUENCE, &eci));
                sd.extend_from_slice(&der_tlv(0xa1, &[])); // optional CRLs
                let mut si = der_tlv(TAG_INTEGER, &[1]); // si version
                let mut ias = der_tlv(TAG_SEQUENCE, &[]); // issuer
                ias.extend_from_slice(&der_tlv(TAG_INTEGER, &[1])); // serial
                si.extend_from_slice(&der_tlv(TAG_SEQUENCE, &ias));
                let mut da = der_tlv(TAG_OID, si_digest_oid);
                da.extend_from_slice(&[TAG_NULL, 0x00]);
                si.extend_from_slice(&der_tlv(TAG_SEQUENCE, &da));
                let mut ea = der_tlv(TAG_OID, enc_oid);
                ea.extend_from_slice(&[TAG_NULL, 0x00]);
                si.extend_from_slice(&der_tlv(TAG_SEQUENCE, &ea));
                si.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &[0xAA])); // encryptedDigest
                if let Some(nested) = nested_payload {
                    let mut nattr = der_tlv(TAG_OID, OID_SPC_NESTED_SIGNATURE);
                    nattr.extend_from_slice(&der_tlv(TAG_SET, nested));
                    si.extend_from_slice(&der_tlv(0xa1, &der_tlv(TAG_SEQUENCE, &nattr)));
                }
                sd.extend_from_slice(&der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &si)));
                let mut ci = der_tlv(TAG_OID, OID_PKCS7_SIGNED_DATA);
                ci.extend_from_slice(&der_tlv(0xa0, &der_tlv(TAG_SEQUENCE, &sd)));
                der_tlv(TAG_SEQUENCE, &ci)
            };
        let empty_store = TrustStore {
            builtin_roots: &[],
            uefi_db: &[],
            uefi_dbx: &[],
        };
        let mut sig_b = MAX_SIG_EVALS;
        // 1. Mismatched SignerInfo digest alg (SHA-384 vs SPC SHA-256) + nested signature traversal.
        let nested_bad = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, OID_SHA256));
        let p7_nested = build_p7(OID_SHA384, OID_RSA_ENCRYPTION, Some(&nested_bad));
        assert_eq!(
            verify_pkcs7_signed_data(
                &mut cache,
                &p7_nested,
                &empty_store,
                CiPolicy::Strict,
                0,
                &mut sig_b,
                &mut rsa_b,
            ),
            Err(CiError::MalformedPkcs7)
        );
        // 2. Unsupported encryption OID -> UnsupportedAlgorithm.
        let p7_bad_enc = build_p7(OID_SHA256, &[0x2a, 0x03], None);
        assert_eq!(
            verify_pkcs7_signed_data(
                &mut cache,
                &p7_bad_enc,
                &empty_store,
                CiPolicy::Strict,
                0,
                &mut sig_b,
                &mut rsa_b,
            ),
            Err(CiError::UnsupportedAlgorithm)
        );
        // 3. Matching alg + RSA OID, signer cert missing from bag -> UntrustedChain.
        let p7_no_cert = build_p7(OID_SHA256, OID_RSA_ENCRYPTION, None);
        assert_eq!(
            verify_pkcs7_signed_data(
                &mut cache,
                &p7_no_cert,
                &empty_store,
                CiPolicy::Strict,
                0,
                &mut sig_b,
                &mut rsa_b,
            ),
            Err(CiError::UntrustedChain)
        );
    }
}
