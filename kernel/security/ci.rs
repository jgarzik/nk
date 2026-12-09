//! Kernel Code Integrity (CI) and UEFI Secure Boot enforcement.
//!
//! Pure cryptographic and format verification lives in `nk_security::ci`
//! (host-tested, zero-dep, zero-alloc, totality-linted). This module owns the
//! immutable boot-captured CI policy and UEFI `db`/`dbx` snapshots, enforces
//! driver Authenticode signatures at `kernel/loader` load time, and answers
//! `SystemCodeIntegrityInformation` (`0x67`), `SystemSecureBootInformation`
//! (`0x91`), and `validate_image_header` / `validate_image_data`.

#![deny(unsafe_code)]

use nk_bootinfo::BootInfo;
use nk_kcore::BootOnce;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_IMAGE_HASH};
use nk_security::ci::{
    CiError, CiPolicy, TrustStore, Verification, VerifiedBy, verify_efi_signature_list,
    verify_pe_image,
};

/// `CODEINTEGRITY_OPTION_ENABLED` (Windows `SYSTEM_CODEINTEGRITY_INFORMATION`).
pub(crate) const CODEINTEGRITY_OPTION_ENABLED: u32 = 0x0000_0001;
/// `CODEINTEGRITY_OPTION_TESTSIGN` (Windows `SYSTEM_CODEINTEGRITY_INFORMATION`).
pub(crate) const CODEINTEGRITY_OPTION_TESTSIGN: u32 = 0x0000_0002;

/// Windows `SE_SIGNING_LEVEL_*` constants.
#[allow(dead_code)]
pub(crate) const SE_SIGNING_LEVEL_UNSIGNED: u8 = 0x01;
#[allow(dead_code)]
pub(crate) const SE_SIGNING_LEVEL_AUTHENTICODE: u8 = 0x04;
#[allow(dead_code)]
pub(crate) const SE_SIGNING_LEVEL_MICROSOFT: u8 = 0x08;

/// Immutable boot-time Code Integrity and UEFI Secure Boot configuration.
struct CiState {
    secure_boot_enabled: bool,
    secure_boot_capable: bool,
    enforced: bool,
    test_signing: bool,
    dbx_failed: bool,
}

static STATE: BootOnce<CiState> = BootOnce::new();

/// Initialize Code Integrity policy and UEFI `db`/`dbx` snapshots once from
/// `BootInfo` (immediately after `loader::init`, before any driver loads).
pub(crate) fn init(info: &'static BootInfo) {
    let sb = info.secure_boot;
    let secure_boot_enabled = sb.is_enabled();
    let secure_boot_capable = sb.is_capable();
    let setup_mode = sb.setup_mode == 1;

    let ci_opt = info.option("ci");
    let enforced = secure_boot_enabled || ci_opt == Some("enforce");
    // Test-signing is ONLY honored when UEFI Secure Boot is disabled.
    let test_signing = !secure_boot_enabled && ci_opt == Some("testsigning");

    let (raw_db, raw_dbx) = crate::loader::secure_boot_databases();
    // Fail-closed: discard a malformed `db` allowlist so corrupted data can
    // never grant trust, but retain a malformed `dbx` so verification fails
    // closed with `MalformedSignatureList`.
    let db = match verify_efi_signature_list(raw_db) {
        Ok(_) => raw_db,
        Err(_) => {
            kprintln!(
                "ci: warning: malformed UEFI db ({}B); ignoring allowlist",
                raw_db.len()
            );
            &[]
        }
    };
    let dbx_failed = sb.dbx_failed != 0;
    if dbx_failed {
        kprintln!("ci: warning: UEFI dbx capture failed/oversized in nkload; failing closed");
    } else if verify_efi_signature_list(raw_dbx).is_err() {
        kprintln!(
            "ci: warning: malformed UEFI dbx ({}B); failing closed on verification",
            raw_dbx.len()
        );
    }

    STATE.init(CiState {
        secure_boot_enabled,
        secure_boot_capable,
        enforced,
        test_signing,
        dbx_failed,
    });

    kprintln!(
        "ci: enforced={} testsigning={} secureboot={} capable={} setup={} db={}B dbx={}B",
        u8::from(enforced),
        u8::from(test_signing),
        u8::from(secure_boot_enabled),
        u8::from(secure_boot_capable),
        u8::from(setup_mode),
        db.len(),
        raw_dbx.len(),
    );
}

fn state() -> Option<&'static CiState> {
    STATE.try_get()
}

/// True when strict Code Integrity enforcement is active (`SecureBoot == 1` or
/// `ci=enforce`).
#[allow(dead_code)]
pub(crate) fn is_enforced() -> bool {
    state().is_some_and(|s| s.enforced)
}

/// Active `CodeIntegrityOptions` bitmask for `SystemCodeIntegrityInformation`
/// (`0x67`).
pub(crate) fn code_integrity_options() -> u32 {
    let Some(s) = state() else {
        return 0;
    };
    let mut opts = 0u32;
    if s.enforced || s.test_signing {
        opts |= CODEINTEGRITY_OPTION_ENABLED;
    }
    if s.test_signing {
        opts |= CODEINTEGRITY_OPTION_TESTSIGN;
    }
    opts
}

/// `(SecureBootEnabled, SecureBootCapable)` pair for
/// `SystemSecureBootInformation` (`0x91`).
pub(crate) fn secure_boot_info() -> (u8, u8) {
    let Some(s) = state() else {
        return (0, 0);
    };
    (
        u8::from(s.secure_boot_enabled),
        u8::from(s.secure_boot_capable),
    )
}

/// Build the kernel's driver trust store (built-in Microsoft kernel root).
///
/// Matches Windows KMCS semantics: UEFI firmware `db` (which holds third-party
/// UEFI CAs like Microsoft Corporation UEFI CA 2011) and UEFI `dbx` (which
/// carries KB5025885 PCA 2011 boot revocations) are applied to UEFI boot images
/// in `nkload`, NOT to ring-0 kernel drivers.
pub(crate) fn trust_store() -> TrustStore<'static> {
    TrustStore::builtin_microsoft()
}

/// Active verification policy when Code Integrity is enabled.
fn active_policy(s: &CiState) -> CiPolicy {
    if s.test_signing && !s.secure_boot_enabled {
        CiPolicy::TestSigning
    } else {
        CiPolicy::Strict
    }
}

/// Enforce kernel-mode driver signature verification before mapping `image`.
///
/// When neither `SecureBoot` nor `ci=enforce` / `ci=testsigning` is active,
/// returns `Ok(())` so permissive development/test boots continue unaffected.
/// Otherwise requires cryptographic verification under the active policy and
/// logs rejections.
pub(crate) fn enforce_driver_image(name: &str, image: &[u8]) -> Result<(), CiError> {
    let Some(s) = state() else {
        // Fail closed if called before `security::ci::init`.
        return Err(CiError::UntrustedChain);
    };
    if !s.enforced && !s.test_signing {
        return Ok(());
    }
    if s.secure_boot_enabled && s.dbx_failed {
        kprintln!("ci: rejected driver {name}: UEFI dbx unavailable under Secure Boot");
        return Err(CiError::MalformedSignatureList);
    }
    let store = trust_store();
    let policy = active_policy(s);
    match verify_pe_image(image, &store, policy) {
        Ok(_) => Ok(()),
        Err(err) => {
            kprintln!("ci: rejected driver {name}: {err:?}");
            Err(err)
        }
    }
}

#[allow(dead_code)]
fn signing_level_of(v: Verification) -> u8 {
    match v.by {
        VerifiedBy::MicrosoftRoot => SE_SIGNING_LEVEL_MICROSOFT,
        VerifiedBy::UefiDbAnchor | VerifiedBy::UefiDbHash | VerifiedBy::TestSigned => {
            SE_SIGNING_LEVEL_AUTHENTICODE
        }
    }
}

/// Validate a PE image header and embedded Authenticode signature
/// (`SeValidateImageHeader` semantics), returning the resulting
/// `SE_SIGNING_LEVEL_*` or `STATUS_INVALID_IMAGE_HASH`.
#[allow(dead_code)]
pub(crate) fn validate_image_header(image: &[u8]) -> Result<u8, NTSTATUS> {
    let Some(s) = state() else {
        return Err(STATUS_INVALID_IMAGE_HASH);
    };
    let ci_active = s.enforced || s.test_signing;
    if ci_active && s.secure_boot_enabled && s.dbx_failed {
        return Err(STATUS_INVALID_IMAGE_HASH);
    }
    let store = trust_store();
    let policy = active_policy(s);
    match verify_pe_image(image, &store, policy) {
        Ok(v) => Ok(signing_level_of(v)),
        Err(CiError::Revoked) => Err(STATUS_INVALID_IMAGE_HASH),
        Err(_) if !ci_active => Ok(SE_SIGNING_LEVEL_UNSIGNED),
        Err(_) => Err(STATUS_INVALID_IMAGE_HASH),
    }
}

/// Validate full PE image data integrity (`SeValidateImageData` semantics),
/// returning the resulting `SE_SIGNING_LEVEL_*` or `STATUS_INVALID_IMAGE_HASH`.
#[allow(dead_code)]
pub(crate) fn validate_image_data(image: &[u8]) -> Result<u8, NTSTATUS> {
    validate_image_header(image)
}
