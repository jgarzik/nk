# Security (`security`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`security` implements Windows security descriptors, SDDL parsing, capability SIDs, tokens and thread impersonation, privilege checking/adjustment, `SeAccessCheck`, and `ACCESS_STATE` capture for filesystems (`fastfat.sys`, `ntfs.sys`, `npfs.sys`), device security (`IoCreateDeviceSecure`), and Ring 3 object opens.

- **Pure logic (`lib/security/`):** validated domain types (`types.rs`: `Sid`, `SidRef`, `Acl`, `AclRef`, `SecurityDescriptor`; `lib.rs`: `Parts` with crate-private fields), security-descriptor/ACL/SID validation & manipulation (`lib.rs`, `sid.rs`, `acl.rs`, `assign.rs`, `descriptor.rs`), SDDL compiler (`sddl.rs`), capability SID SHA-256 derivation (`capability.rs`), `Token` model & `SeAccessCheck` evaluation (`token.rs`, `access.rs`), token query/set info-class rules (`information.rs`: `TokenSetClass`, `TokenSet`).
- **Kernel glue (`kernel/security/`):** `mod.rs`, `rm.rs`, `token.rs`, `access.rs`, `audit.rs`, `impersonate.rs`, `zwtoken.rs`, `kernel/object/security.rs`.

---

## Key Design Decisions & Invariants

- **Deduplicated security-descriptor store (`kernel/object/security.rs`, `lib/object/descriptors.rs`):** File and object descriptors (`ObLogSecurityDescriptor`) are hashed and stored as refcounted self-relative copies behind Windows' fast-reference slot in `OBJECT_HEADER.SecurityDescriptor` (low count bits zero). Equal descriptors across thousands of NTFS/FAT files share one pool allocation; over-dereferencing fast-fails (`0x139`). Internal callers read stored descriptors as immutable `&[u8]` slices through `#[must_use] SdRef::bytes()` rather than raw pointers. Device objects keep their own descriptor in `DEVICE_OBJECT.SecurityDescriptor` (defaulted via `security::default_device_sd` or parsed from SDDL in `IoCreateDeviceSecure`).
- **Token model & lock-free privilege adjustment (`lib/security/token.rs`, `kernel/security/zwtoken.rs`):**
  - Boot creates the SYSTEM logon token (`Token::system`, with Windows' default enabled/disabled privileges — notably `SeCreatePagefilePrivilege` and `SeLockMemoryPrivilege` enabled by default, `SeBackupPrivilege`/`SeRestorePrivilege` disabled by default) and the anonymous logon token (`Token::anonymous`, `S-1-5-7`, zero groups/privileges).
  - Initial user SID and group SIDs are immutable after creation (stored as validated `nk_security::Sid`); privilege enable bits (`luid < 64`) mutate lock-free via `AtomicU64` in `NtAdjustPrivilegesToken`, integrity RIDs lower atomically via CAS, and mutable defaults (default DACL as `Option<nk_security::Acl>`, primary group, `group_attrs`, and `TokenOwner` owner-check-and-store) mutate atomically under `TokenBody::defaults` (`Rank::Descriptors`). All access/privilege checks (`SeAccessCheck`, `NtAccessCheck`, `SePrivilegeCheck`, `SeSinglePrivilegeCheck`, `NtPrivilegeCheck`, `NtCompareTokens`, `SeAssignSecurity`, `SeFilterToken`) read live snapshots so adjusted privileges and group attributes take effect immediately. Interior subject capture uses RAII `security::token::SubjectContext` (owning `ObRef<TokenBody>` references released on drop); `SeLockSubjectContext` enters the critical regions drivers expect without needing a contended token lock.
  - `NtAllocateLocallyUniqueId` and `security::token::allocate_luid` share one monotonic LUID generator.
- **Impersonation (`kernel/security/impersonate.rs`):** Stored directly at Windows' PDB-checked `ETHREAD.ClientSecurity` and `CrossThreadFlags` offsets so drivers can inspect them inline, serialized under one global impersonation lock (references are dropped outside the lock). Interior callers pass owned, non-`Copy` `Worn { token: ObRef<TokenBody>, .. }` values and `OpenAsSelf` temporarily suspends impersonation behind RAII `SuspendedImpersonation`. Supports `SeCreateClientSecurity` (using the target thread's impersonation token or its owning process's primary token), `SeImpersonateClientEx`, `PsImpersonateClient`, `ZwImpersonateAnonymousToken` (enforcing `THREAD_IMPERSONATE` in `UserMode`), `ThreadImpersonationToken`, `NtOpenThreadTokenEx` (enforcing thread query access in `UserMode` and duplicating primary tokens to `TokenType::Impersonation` on open, including ALPC client impersonation), and `ZwDuplicateToken` (enforcing `TOKEN_DUPLICATE` and effective-only stripping).
- **Security Reference Monitor Phase 1 (`kernel/security/rm.rs`):** Boot creates permanent `\SECURITY`, permanent notification event `\SECURITY\LSA_AUTHENTICATION_INITIALIZED`, permanent LPC port `\SeRmCommandPort`, and seeds the `0x3e7` SYSTEM logon session (`Rank::TableLeaf`). A dedicated kernel thread accepts `lsass.exe`, connects back to `\SeLsaCommandPort`, and services RM logon-session create/delete and initialization commands so unmodified Windows `lsass.exe` (`lsasrv.dll` + `samsrv.dll`) initializes and creates real service/logon tokens via `NtCreateToken`/`NtCreateTokenEx`/`NtCreateLowBoxToken` (validating package/capability SIDs and honoring `TokenIsAppContainer`) and `NtAdjustGroupsToken`.
- **Access & privilege enforcement (`kernel/security/access.rs`, `kernel/security/audit.rs`, `kernel/security/mod.rs`):**
  - `SeAccessCheck`, `NtAccessCheck`, `NtAccessCheckByType`, `NtAccessCheckAndAuditAlarm`, and `NtAccessCheckByTypeAndAuditAlarm` evaluate DACLs against the live subject context (impersonation token if present, else primary token), enforcing `SeBackupPrivilege`/`SeRestorePrivilege` overrides and `MAXIMUM_ALLOWED` mapping. Audit-alarm syscalls (`Nt*AuditAlarm`) enforce `SeAuditPrivilege` in `UserMode` and report `GenerateOnClose = FALSE` while auditing is off. `\Device\PhysicalMemory` carries a `LOCAL_SYSTEM`-only security descriptor.
  - `SeSinglePrivilegeCheck` gates privileged syscalls (`NtCreatePagingFile` -> `SeCreatePagefilePrivilege`, `NtLockVirtualMemory(MAP_SYSTEM)` -> `SeLockMemoryPrivilege`, `NtLoadDriver`/`NtUnloadDriver`/`NtSetSystemInformation(38)` -> `SeLoadDriverPrivilege`, `NtSetSystemInformation(39/47/48/123)` -> `SeTcbPrivilege`, `NtSetSystemInformation(195)` -> `SeTcbPrivilege`/`SeLoadDriverPrivilege`, `NtSetSystemInformation(82)` -> `SeIncreaseBasePriorityPrivilege`, `NtOpenSession` lazy permanent creation -> `SeCreatePermanentPrivilege`, `NtFreeze/ThawTransactions` -> `SeBackupPrivilege`). Kernel-only exports (`NtGetEnvironmentVariableEx`, `NtQueryEnvironmentVariableInfoEx`) return `STATUS_PRIVILEGE_NOT_HELD` in `UserMode`, and kernel-pointer classes in `NtSetSystemInformation` (`26`, `27`, `54`, `0x4B`, `0x83`) and `NtPowerInformation` (`41`, `INTERNAL_DRIPS_*`) are restricted to `KernelMode`.
  - `NtSetSecurityObject` validates owner SIDs in `UserMode` via `Token::valid_owner`, maps generic access bits in newly supplied DACL/SACL entries against the object type's `GenericMapping` (`ObSetSecurityObjectByPointer` -> `nk_security::acl::applied`, matching `RtlpApplyAclToObject`), and `SeAssignSecurity` honors the caller's `PreviousMode`.
  - `RtlReplaceSidInSd` verifies `RtlLengthSid(owner/group) == old_len` before comparing slices to avoid OOB reads on shorter SIDs.
- **SDDL & capability SIDs:** `IoCreateDeviceSecure` parses SDDL owner/group/DACL strings (`lib/security/sddl.rs`, stopping on unrecognized syntax rather than silently ignoring it). `RtlDeriveCapabilitySidsFromName` derives SHA-256 capability SIDs (`S-1-5-32-*` / `S-1-15-3-1024-*`) and preserves Windows 8's 12 legacy capability SIDs (`0x139` fast-fail on null output).

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Mandatory Integrity Control (MIC) & AppContainers | Token integrity levels are reported in queries, but no mandatory label policy or AppContainer sandboxing is enforced yet (Phase 14). |
| Security auditing (SACLs) | SACLs are stored and preserved in descriptors, but no audit events are generated. |
| Logon sessions | RM tracks active logon sessions and `lsass.exe` creates real service/logon tokens via `NtCreateToken*`, though interactive multi-user domain/Kerberos authentication is not yet exercised. |
| `SE_EXPORTS` tail | Verified against WDK probe through `0x210`; trailing fields (`0x210..0x230`) unexercised. |

---

## Pointers

- Pure logic: `lib/security/` (`lib.rs`, `types.rs`, `sid.rs`, `acl.rs`, `assign.rs`, `descriptor.rs`, `sddl.rs`, `capability.rs`, `token.rs`, `access.rs`, `information.rs`)
- Kernel implementation: `kernel/security/` (`mod.rs`, `rm.rs`, `token.rs`, `access.rs`, `audit.rs`, `impersonate.rs`, `zwtoken.rs`), `kernel/object/security.rs`
