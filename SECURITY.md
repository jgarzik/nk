# Security

NK is a research kernel, not a system to deploy.

## What NK does not protect against

- **Drivers are fully trusted.** A loaded driver runs in kernel mode with
  access to all memory. NK checks that an image is well formed and that
  its imports resolve; it does not verify signatures or restrict what a
  driver does. Load only drivers you trust, in a virtual machine.
- **Not hardened against untrusted user-mode code.** NK runs unmodified
  Windows 10 Ring 3 binaries (`ntdll.dll`, `smss.exe`, `csrss.exe`,
  `cmd.exe`, etc.) in per-process address spaces and enforces `PreviousMode`
  probing, privilege checks, and `SeAccessCheck` handle/object access
  checks for NT compatibility (note: until default security descriptors
  are assigned at object insertion, process, thread, token, and ALPC
  objects created without an explicit SD have a null SD), not as a
  production security boundary (full security hardening is Phase 14).
- **Known weaknesses** in the memory layout are listed under "Known
  limits" in `doc/BOOT.md`: for example, the direct map is a writable
  alias of kernel text, and driver stack cookies are seeded from the CPU
  cycle counter (separate from the loader's `BootInfo::entropy` block
  supplied to `cng.sys`).

Checks such as pool guard bytes and bad-free detection exist to catch
bugs during development. They are not security mitigations.

## Reporting a problem

For an ordinary bug, including a crash or a wrong result from a driver
routine, open a public issue.

If you believe you have found something that should not be discussed in
public first, use GitHub's private vulnerability reporting on this
repository ("Report a vulnerability" under the Security tab).
