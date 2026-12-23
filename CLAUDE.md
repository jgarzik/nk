nk: stable-Rust (no nightly, never pin a version) NT-compatible kernel,
x86-64 + arm64. Crates have no `src/` dirs. Code that touches a CPU or
device goes in `kernel/arch/` or `kernel/hal/`; pure logic goes in `lib/`
where the host can unit-test it.

## Mission
- Golden rule: an unmodified Windows 10 (2004-22H2, NT 10.0.19041-19045)
  kernel driver cannot tell NK from Windows. The driver ABI is binding:
  exports, calling conventions, structure layouts, IRQL and lifetime
  rules. What no binary can observe is ours to design.
- NK is `ntoskrnl.exe` + `hal.dll` + a loader, nothing else. Bus, ACPI,
  storage, file-system, framework and window-system drivers are
  Microsoft's binaries; so is all of user mode. Destination: Microsoft's
  WinPE at a `cmd.exe` prompt (`doc/ROADMAP.md`).
- x86-64 and arm64 in sync: Windows driver binaries are x86-64, while the
  kernel stays portable across x86-64 and aarch64. Every push compiles and
  boots both architectures in CI (`gate` on x86-64 and `gate-arm` on
  `ubuntu-24.04-arm`), and `make gate-full` runs both locally.
- Scope follows the import tables of real binaries (`ledger/`), not the
  size of the Windows export list.
- NK code is written fresh from public Microsoft documentation, WDK headers
  and samples, public symbols, and black-box behavior of binaries we are
  licensed to run (`CONTRIBUTING.md#provenance`). Never copy, translate, or
  consult leaked Windows/WRK code, ReactOS, Wine, or proprietary disassembly.

## Build / verify
- Makefile targets only. Three gates: every commit passes `make gate-fast`
  (GATE-FAST-OK); every merged tip of `updates` passes `make gate`
  (GATE-OK); `make gate-full` (GATE-FULL-OK, both arches) runs nightly
  and at milestones.
- Bisectable: every commit passes the fast gate alone, every merged tip
  the batch gate. `main` is protected: commit on a branch (`updates`);
  the maintainer pushes and merges. Never amend. Never commit after a
  gate whose exit status was hidden by a pipe.
- Microsoft's binaries running in boot scenarios are the proof of the
  driver ABI. During a phase, keep: layout checks against Microsoft's
  PDB/WDK tables, host unit tests for algorithmic `lib/` code, golden
  lists, and a failing test first for every bug. Write no NK boot
  self-test for a routine a Microsoft binary already runs in a scenario.
- Hardening (failure paths, cleanup, soak, mutants, the arm64 mirror)
  runs on a tagged snapshot after a phase's proof, never in front of a
  commit.
- Tests clean up after themselves; all output lives under `target/`.

## Rules
- No fake success. A missing import rejects the driver load and names
  the symbol. An export that cannot do its job fails per its contract or
  bugchecks; it never returns success without doing the work.
- Structs a binary can see, documented or private, live in `lib/ntabi` as
  `#[repr(C)]` with const size/offset asserts. Never hand a driver a larger
  private struct, and never hold a Rust reference into memory a driver can
  write.
- Windows binaries are never committed. Fixtures are fetched by URL and
  pinned by SHA-256 (`fixtures/manifest.toml`); a missing fixture is a
  SKIP, never a PASS.
- Generic code plus arch callbacks in `kernel/arch/{x86_64,aarch64}/`;
  no scattered `#[cfg(target_arch)]`.
- SMP-safe from the start: per-CPU state behind the PCR, real locks, no
  single-CPU assumptions, even while only the boot CPU runs.
- Boundaries and `unsafe`: `doc/BOUNDARIES.md`. `// SAFETY:` on every block,
  `# Safety` on every unsafe fn, no `static mut`.
- Document as you go, in the same commit. Record NK's decisions; link to
  Microsoft's documentation instead of restating it.
- No CHANGELOG/NEWS files. No dead or speculative code.
- Releases: version in the workspace `Cargo.toml`, tag `vX.Y.Z`, images
  from `make dist` (no Windows binaries in them).

- A bug found, in new code or old, in NK or in its tests, is fixed or
  written into `doc/BUGS.md` in the same piece of work; the commit that
  fixes one deletes its entry.
- Locks: `doc/LOCKING.md` states the rank bands and cross-subsystem rules
  (`kernel/kcore/spinlock.rs` is the authoritative rank list); update
  `doc/LOCKING.md` whenever rank bands or cross-subsystem ordering rules change.

Design: `doc/DESIGN.md`, per part `doc/design/`. Phases: `doc/ROADMAP.md`.
Tests: `doc/TESTING.md`. Known bugs: `doc/BUGS.md`.
