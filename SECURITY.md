# Security

NK is a research kernel, not a system to deploy.

## What NK does not protect against

- **Drivers run in kernel mode without HVCI confinement.** When UEFI
  Secure Boot is enabled, `nkload` verifies `\NK\nkkrnl.exe` against the
  firmware's UEFI `db`/`dbx` signature databases (`CiPolicy::UefiSecureBoot`)
  and ignores unsigned `\NK\cmdline.txt`. When Secure Boot is enabled or
  `ci=enforce` is set on the kernel command line, `nkkrnl` enforces Windows
  KMCS driver verification (`CiPolicy::Strict`: Authenticode PE signature
  chaining to the built-in Microsoft Root CA 2010 anchor with Windows System
  Component or WHQL EKU; UEFI `db` CAs are not trusted as ring-0 kernel roots
  and UEFI `dbx` cert revocations are not applied to inbox driver chains;
  `STATUS_INVALID_IMAGE_HASH` on unsigned, tampered, or untrusted images;
  `ci=testsigning` is honored only when Secure Boot is disabled). When
  firmware advertises an IOMMU (ACPI `DMAR` Intel VT-d or `IVRS` AMD-Vi on
  x86-64, or `IORT` ARM SMMUv3 on arm64), NK auto-enables strict per-device
  non-identity IOVA DMA isolation with deny-all default and synchronous IOTLB
  invalidation (disable with `iommu=off`). However, in default non-Secure-Boot
  development boots signature enforcement is off, and once loaded a driver
  still executes in Ring 0 without HVCI/VBS confinement. Load only drivers you
  trust, in a virtual machine.
- **Not hardened against untrusted user-mode code.** NK runs unmodified
  Windows 10 Ring 3 binaries (`ntdll.dll`, `smss.exe`, `csrss.exe`,
  `cmd.exe`, etc.) in per-process address spaces and enforces `PreviousMode`
  probing, privilege checks, `SeAccessCheck` handle/object DACL, Mandatory
  Integrity Control (MIC), and AppContainer package/capability access checks,
  default security descriptors derived from the creator token's default
  DACL/owner on securable objects (processes, threads, tokens, ALPC ports,
  sections, events, directories, etc.), and `DIRECTORY_TRAVERSE` checks for
  NT compatibility, not as a production security boundary (full security
  hardening is Phase 14).
- **Known weaknesses** in the boot memory layout are listed under "Known
  limits" in `doc/BOOT.md` (UEFI runtime code regions mapped RWX and the
  early boot stack prior to switching to a guarded kernel stack); the direct
  physical map itself is NX everywhere and maps kernel/driver non-writable
  sections, `BootInfo`, immutable boot modules, Secure Boot `db`/`dbx`
  snapshots, `ZERO_FRAME`, and wiped boot entropy RO+NX on both x86-64 and
  arm64. Security cookies (driver stack cookies, KUSD cookie, per-process
  cookies, and `ntdll` `RngData`) are drawn from an in-kernel ChaCha20 CSPRNG
  seeded early from `BootInfo::entropy` without consuming the loader's
  one-shot block for `cng.sys`.

Checks such as pool guard bytes and bad-free detection exist to catch
bugs during development. They are not security mitigations.

## Reporting a problem

For an ordinary bug, including a crash or a wrong result from a driver
routine, open a public issue.

If you believe you have found something that should not be discussed in
public first, use GitHub's private vulnerability reporting on this
repository ("Report a vulnerability" under the Security tab).
