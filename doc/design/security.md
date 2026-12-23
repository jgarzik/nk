# Security (`security`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`security` implements Windows security descriptors, SDDL parsing, capability
SIDs, tokens and thread impersonation, privilege checking and adjustment,
`SeAccessCheck` (MIC, DACL, restricted tokens, AppContainer), Security
Reference Monitor Phase 1 (`\SeRmCommandPort`), and Code Integrity / UEFI
Secure Boot verification. Pure domain types, SDDL/ACL/SD/access evaluation,
and zero-alloc Authenticode/X.509/PKCS#7/RSA-4096 verification live in
`lib/security/`; kernel glue lives in `kernel/security/` and
`kernel/object/security.rs`.

## Design decisions and invariants

- **Deduplicated security-descriptor store:** `ObLogSecurityDescriptor`
  hashes and stores refcounted self-relative descriptors behind
  `OBJECT_HEADER.SecurityDescriptor` so identical descriptors across
  thousands of files share one pool block (fast-failing `0x139` on
  over-dereference). Callers read descriptors as `&[u8]` through `SdRef`.
  Device objects keep their own descriptor on `DEVICE_OBJECT`.
- **Token model and lock-free privilege updates:** Boot creates the SYSTEM
  token (with Windows' default enabled/disabled privileges) and anonymous
  token (`S-1-5-7`). User and group SIDs are immutable; privilege enable bits
  mutate lock-free via `AtomicU64`, integrity RIDs lower via CAS, and mutable
  defaults (default DACL, primary group, group attributes, owner, and live
  `modified_id` LUID bumped on every mutation) update under
  `TokenBody::defaults` (`Rank::Descriptors`). All access and privilege
  checks read live snapshots. `SeSubProcessToken` gives child processes a
  distinct primary token whose object descriptor uses the child's defaults
  (verified against the Windows 10 oracle).
- **Impersonation:** Stored at Windows' PDB-checked `ETHREAD.ClientSecurity`
  and `CrossThreadFlags` offsets under one global impersonation lock
  (dropping token refs outside the lock). Supports `SeCreateClientSecurity`,
  `SeImpersonateClientEx`, `PsImpersonateClient`, anonymous impersonation,
  `OpenAsSelf` RAII suspension, and `NtOpenThreadTokenEx` /
  `ZwDuplicateToken`.
- **Security Reference Monitor Phase 1:** Boot creates `\SECURITY`,
  `\SECURITY\LSA_AUTHENTICATION_INITIALIZED`, `\SeRmCommandPort`, and the
  `0x3e7` SYSTEM logon session. A kernel thread accepts `lsass.exe`, connects
  to `\SeLsaCommandPort`, and handles logon-session commands so unmodified
  `lsass.exe` initializes and creates service/logon and LowBox tokens.
- **MIC, DACL, restricted tokens, and AppContainer:** Access checks evaluate
  MS-DTYP 2.5.3.2 Mandatory Integrity Control (`SYSTEM_MANDATORY_LABEL_ACE`,
  defaulting unlabeled objects to Medium `0x2000` with `NO_WRITE_UP`) before
  DACL evaluation, followed by dual-pass restricted-SID checks and
  AppContainer Pass 2 sandbox checks (`ALL APPLICATION PACKAGES`, package
  SID, parent package SID, enabled capability SIDs).
  `LABEL_SECURITY_INFORMATION` merges mandatory labels into the SACL without
  dropping audit ACEs and requires `SeRelabelPrivilege` in `UserMode` to raise
  labels.
  `RtlCapabilityCheck` and `SeIsParentOfChildAppContainer` enforce package
  and capability relationships. Privileged syscalls gate on their exact
  Windows privilege (`SeTcbPrivilege`, `SeLoadDriverPrivilege`,
  `SeBackupPrivilege`, `SeCreatePagefilePrivilege`, `SeLockMemoryPrivilege`,
  `SeCreatePermanentPrivilege`, `SeAuditPrivilege`, etc.), and kernel-pointer
  info classes reject `UserMode`.
- **SDDL and capability SIDs:** SDDL parsing supports owner, group, DACL, and
  SACL mandatory labels (`S:(ML;...)`), failing loudly on unrecognized syntax.
  `RtlDeriveCapabilitySidsFromName` computes SHA-256 capability SIDs and
  preserves Windows 8's 12 legacy capability SIDs.
- **Code Integrity and UEFI Secure Boot:** `nkload` captures `SecureBoot`,
  `SetupMode`, and bounded `db`/`dbx` snapshots (256 KiB cap each, mapped
  RO+NX), verifying `\NK\nkkrnl.exe` against `db`/`dbx` and ignoring unsigned
  `\NK\cmdline.txt` when `SecureBoot == 1`. `lib/security/ci.rs`
  (`#![forbid(unsafe_code)]`, zero-alloc, totality-linted) verifies
  Authenticode PE32/PE32+ SHA-256/384/512 digests, canonical DER X.509 v3
  chains, PKCS#7 `SignedData` (including nested SHA-256 signatures), stack-
  only 2048/3072/4096-bit RSA-PKCS#1 v1.5, and UEFI `EFI_SIGNATURE_LIST`
  entries. When `SecureBoot == 1` or `ci=enforce`, `kernel/loader` enforces
  Windows KMCS (chaining to Microsoft Root CA 2010 with Windows System
  Component or WHQL EKU; UEFI `db`/`dbx` do not trust third-party ring-0 CAs
  or brick inbox drivers), returning `STATUS_INVALID_IMAGE_HASH` on rejection.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| AppContainer namespace & LPAC | MIC, AppContainer DACL/capability, and parent-child checks are enforced; per-package `\AppContainerNamedObjects` redirection and LPAC (`S-1-15-2-2`) are not yet implemented. |
| Security auditing (SACLs) | SACLs are stored and preserved, but no audit events are generated. |
| Logon sessions | RM tracks sessions and `lsass.exe` creates real logon tokens; interactive multi-user domain/Kerberos authentication is not exercised. |
| `SE_EXPORTS` tail | Verified against WDK probe through `0x210`; trailing fields (`0x210..0x230`) unexercised. |
| Catalogs & HVCI | Embedded PE Authenticode and UEFI `db`/`dbx` are enforced; `.cat` catalogs, OCSP/CRL, and HVCI/ELAM are not yet implemented. |
