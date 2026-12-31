//! Live kernel Code Integrity (CI) and UEFI Secure Boot proof (`ci.verify`).
//!
//! Runs with `ci=enforce` on both x86-64 and arm64 (`[x86_64-ci]`, `[aarch64-ci]`):
//! 1. Verifies `SystemCodeIntegrityInformation` (`0x67`) reports
//!    `CODEINTEGRITY_OPTION_ENABLED` and `SystemSecureBootInformation` (`0x91`)
//!    returns the boot-captured Secure Boot state.
//! 2. Verifies built-in Microsoft Root Certificate Authority 2010 (RSA-4096)
//!    on the live kernel stack.
//! 3. Proves live Authenticode verification, 1-bit tamper rejection, UEFI `db`
//!    hash allowlisting, and UEFI `dbx` revocation precedence (over both `db`
//!    and valid Microsoft signatures) on real Microsoft-signed boot drivers
//!    when present and on a synthetic native PE32+ image.
//! 4. Proves `loader::load` enforces CI at driver load time, rejecting unsigned
//!    and WDK test-signed drivers with `STATUS_INVALID_IMAGE_HASH` (`0xC0000428`).

#![deny(unsafe_code)]

use crate::lib::bootinfo::BootInfo;
use crate::lib::security::ci::{
    CiError, CiPolicy, EFI_CERT_SHA256_GUID, TrustStore, VerifiedBy, parse_x509,
    pe_authenticode_sha256, verify_pe_image,
};
use crate::loader::{self, LoadError};
use crate::security::ci::{self, CODEINTEGRITY_OPTION_ENABLED};
use crate::syscall::capture::{UserInOutBuf, UserOut};
use crate::test::{Group, Report};
use alloc::vec;
use alloc::vec::Vec;
use nk_ntabi::status::{STATUS_INVALID_IMAGE_HASH, STATUS_SUCCESS};

pub(super) static GROUP: Group = Group {
    names: &["ci.verify", "ci.verify.test-signed"],
    run: run_core,
    manual: true,
};

pub(super) static GROUP_X64: Group = Group {
    names: &[
        "ci.verify.x64",
        "ci.verify.ms-driver",
        "ci.verify.x64.test-signed",
    ],
    run: run_with_ms_driver,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[&GROUP, &GROUP_X64];

fn build_efi_sha256_list(hash: &[u8; 32]) -> Vec<u8> {
    let sig_size = (16 + 32) as u32;
    let list_size = 28 + sig_size;
    let mut out = Vec::new();
    out.extend_from_slice(&EFI_CERT_SHA256_GUID);
    out.extend_from_slice(&list_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&sig_size.to_le_bytes());
    out.extend_from_slice(&[0x5Au8; 16]); // SignatureOwner
    out.extend_from_slice(hash);
    out
}

/// Build a structurally valid native PE32+ driver image (unsigned) that passes
/// `crate::lib::pe::Pe::parse`, `check_machine(MACHINE_NATIVE)`, and
/// `loader::validate_headers`.
fn synthetic_native_pe32_plus() -> Vec<u8> {
    let mut pe = vec![0u8; 0x400];
    pe[0] = b'M';
    pe[1] = b'Z';
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    // COFF FileHeader at 0x84: Machine, NumberOfSections=1, SizeOfOptionalHeader=0xF0.
    pe[0x84..0x86].copy_from_slice(&crate::lib::pe::MACHINE_NATIVE.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
    // OptionalHeader (PE32+) at 0x98.
    let opt = 0x98usize;
    pe[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    // AddressOfEntryPoint = 0x1000
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    // ImageBase = 0xFFFF_F800_1000_0000
    pe[opt + 24..opt + 32].copy_from_slice(&0xFFFF_F800_1000_0000u64.to_le_bytes());
    // SectionAlignment = 0x1000, FileAlignment = 0x200
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    // SizeOfImage = 0x2000, SizeOfHeaders = 0x200
    pe[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    // Subsystem = IMAGE_SUBSYSTEM_NATIVE (1)
    pe[opt + 68..opt + 70].copy_from_slice(&1u16.to_le_bytes());
    // NumberOfRvaAndSizes = 16
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    // Section header 0 at 0x98 + 0xF0 = 0x188: `.text`
    let sh = opt + 0xF0;
    pe[sh..sh + 5].copy_from_slice(b".text");
    pe[sh + 8..sh + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
    pe[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    pe[sh + 16..sh + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    pe[sh + 20..sh + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
    pe[sh + 36..sh + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ
    pe[0x200..0x204].copy_from_slice(&[0x90, 0x90, 0x90, 0xc3]);
    pe
}

fn verify_ci_core() -> Result<(), &'static str> {
    if (ci::code_integrity_options() & CODEINTEGRITY_OPTION_ENABLED) == 0 {
        return Err("ci.verify expects ci=enforce (or SecureBoot=1)");
    }

    // 1. Query SystemCodeIntegrityInformation (0x67 / 103) and
    //    SystemSecureBootInformation (0x91 / 145) through NtQuerySystemInformation.
    let mut ci_buf = [0u8; 8];
    let mut ci_ret = 0u32;
    let st_ci = super::with_kernel_rq(|rq| {
        crate::executive::syscalls::query_system_information(
            rq,
            103,
            UserInOutBuf::from_mut_slice(&mut ci_buf, rq),
            8,
            UserOut::from_local(&mut ci_ret, rq),
        )
    });
    let st_ci = match st_ci {
        Ok(ok) => ok.as_raw(),
        Err(e) => e.as_raw(),
    };
    if st_ci != STATUS_SUCCESS || ci_ret != 8 {
        return Err("SystemCodeIntegrityInformation (0x67) query failed");
    }
    let ci_len = u32::from_le_bytes([ci_buf[0], ci_buf[1], ci_buf[2], ci_buf[3]]);
    let ci_opts = u32::from_le_bytes([ci_buf[4], ci_buf[5], ci_buf[6], ci_buf[7]]);
    if ci_len != 8 || (ci_opts & CODEINTEGRITY_OPTION_ENABLED) == 0 {
        return Err("SystemCodeIntegrityInformation did not report CODEINTEGRITY_OPTION_ENABLED");
    }

    let mut sb_buf = [0xffu8; 2];
    let mut sb_ret = 0u32;
    let st_sb = super::with_kernel_rq(|rq| {
        crate::executive::syscalls::query_system_information(
            rq,
            145,
            UserInOutBuf::from_mut_slice(&mut sb_buf, rq),
            2,
            UserOut::from_local(&mut sb_ret, rq),
        )
    });
    let st_sb = match st_sb {
        Ok(ok) => ok.as_raw(),
        Err(e) => e.as_raw(),
    };
    if st_sb != STATUS_SUCCESS || sb_ret != 2 {
        return Err("SystemSecureBootInformation (0x91) query failed");
    }
    let (expected_en, expected_cap) = ci::secure_boot_info();
    if sb_buf != [expected_en, expected_cap] {
        return Err("SystemSecureBootInformation mismatch with ci::secure_boot_info");
    }

    // 2. Verify built-in Microsoft Root CA 2010 parses cleanly on the kernel stack.
    let root = parse_x509(crate::lib::security::ci_roots::MS_ROOT_CA_2010_DER)
        .map_err(|_| "failed to parse built-in MS Root CA 2010")?;
    if !root.is_ca || !root.ku_key_cert_sign {
        return Err("built-in MS Root CA 2010 missing CA/keyCertSign");
    }

    // 3. Synthetic unsigned PE: strict rejects Unsigned, loader::load rejects
    //    STATUS_INVALID_IMAGE_HASH, UEFI db SHA-256 is ignored under Strict
    //    and allowed under UefiSecureBoot, and dbx revokes.
    let unsigned_pe = synthetic_native_pe32_plus();
    let store = ci::trust_store();
    if verify_pe_image(&unsigned_pe, &store, CiPolicy::Strict) != Err(CiError::Unsigned) {
        return Err("unsigned PE was not rejected as Unsigned");
    }
    match loader::load("ci_unsigned.sys", &unsigned_pe) {
        Err(ref e @ LoadError::CodeIntegrity(CiError::Unsigned))
            if e.status() == STATUS_INVALID_IMAGE_HASH => {}
        _ => {
            return Err(
                "loader::load did not reject unsigned driver with STATUS_INVALID_IMAGE_HASH",
            );
        }
    }

    // UEFI `db` SHA-256 allowlist must NOT accept unsigned kernel drivers under
    // `Strict`, MUST accept under `UefiSecureBoot`, and `dbx` MUST override `db`.
    let pe_hash = pe_authenticode_sha256(&unsigned_pe)
        .map_err(|_| "pe_authenticode_sha256 failed on synthetic PE")?;
    let db = build_efi_sha256_list(&pe_hash);
    let db_store = TrustStore {
        builtin_roots: store.builtin_roots,
        uefi_db: &db,
        uefi_dbx: &[],
    };
    if verify_pe_image(&unsigned_pe, &db_store, CiPolicy::Strict) != Err(CiError::Unsigned) {
        return Err("Strict kernel policy must not allowlist unsigned driver via UEFI db");
    }
    match verify_pe_image(&unsigned_pe, &db_store, CiPolicy::UefiSecureBoot) {
        Ok(v) if v.by == VerifiedBy::UefiDbHash && v.pe_sha256 == pe_hash => {}
        _ => return Err("UEFI db SHA-256 allowlist failed under UefiSecureBoot"),
    }
    let dbx_store = TrustStore {
        builtin_roots: store.builtin_roots,
        uefi_db: &db,
        uefi_dbx: &db,
    };
    if verify_pe_image(&unsigned_pe, &dbx_store, CiPolicy::UefiSecureBoot) != Err(CiError::Revoked)
    {
        return Err("UEFI dbx SHA-256 revocation did not override db allowlist");
    }
    Ok(())
}

fn verify_ms_driver(r: &mut Report) {
    let store = ci::trust_store();
    let Some((name, bytes)) = ["acpi.sys", "fastfat.sys", "disk.sys", "cng.sys"]
        .into_iter()
        .find_map(|n| loader::boot_file(n).map(|b| (n, b)))
    else {
        r.skip(
            "ci.verify.ms-driver",
            format_args!("no Microsoft-signed boot driver fixture staged"),
        );
        return;
    };

    let res = (|| -> Result<(), &'static str> {
        let v = verify_pe_image(bytes, &store, CiPolicy::Strict)
            .map_err(|_| "real Microsoft-signed driver failed strict CI")?;
        if v.by != VerifiedBy::MicrosoftRoot {
            return Err("real Microsoft-signed driver not verified via MicrosoftRoot");
        }
        // Flip 1 bit in PE code -> MUST fail DigestMismatch.
        let mut tampered = bytes.to_vec();
        if tampered.len() > 0x1000 {
            tampered[0x1000] ^= 0x01;
            if verify_pe_image(&tampered, &store, CiPolicy::Strict) != Err(CiError::DigestMismatch)
            {
                return Err("tampered Microsoft driver was not rejected with DigestMismatch");
            }
        }
        // Revoking the driver's Authenticode hash in dbx overrides valid MS signature.
        let dbx = build_efi_sha256_list(&v.pe_sha256);
        let revoked_store = TrustStore {
            builtin_roots: store.builtin_roots,
            uefi_db: store.uefi_db,
            uefi_dbx: &dbx,
        };
        if verify_pe_image(bytes, &revoked_store, CiPolicy::Strict) != Err(CiError::Revoked) {
            return Err("dbx image-hash revocation did not override Microsoft-signed driver");
        }
        Ok(())
    })();
    match res {
        Ok(()) => r.ok_with("ci.verify.ms-driver", format_args!("verified {name}")),
        Err(why) => r.fail("ci.verify.ms-driver", format_args!("{why}")),
    }
}

fn verify_test_signed(r: &mut Report, verdict: &str) {
    let Some((name, bytes)) = ["sioctl.sys", "cancel.sys", "kmdf-echo.sys"]
        .into_iter()
        .find_map(|n| loader::boot_file(n).map(|b| (n, b)))
    else {
        r.skip(
            verdict,
            format_args!("no WDK test-signed fixture staged (sioctl.sys/cancel.sys)"),
        );
        return;
    };
    match loader::load("ci_test_signed.sys", bytes) {
        Err(ref e @ LoadError::CodeIntegrity(CiError::UntrustedChain))
            if e.status() == STATUS_INVALID_IMAGE_HASH =>
        {
            r.ok_with(
                verdict,
                format_args!("rejected {name} with STATUS_INVALID_IMAGE_HASH"),
            );
        }
        _ => r.fail(
            verdict,
            format_args!("loader::load did not reject WDK test-signed {name} under ci=enforce"),
        ),
    }
}

fn run_core(r: &mut Report, _info: &BootInfo) {
    r.check("ci.verify", verify_ci_core);
    verify_test_signed(r, "ci.verify.test-signed");
}

fn run_with_ms_driver(r: &mut Report, _info: &BootInfo) {
    r.check("ci.verify.x64", verify_ci_core);
    verify_ms_driver(r);
    verify_test_signed(r, "ci.verify.x64.test-signed");
}
