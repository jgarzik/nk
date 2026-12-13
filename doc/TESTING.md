# Testing

Windows 10 (10.0.19045.2006) defines expected behavior. NK combines host unit tests, compile-time ABI/PDB verification, real unmodified Microsoft binaries booted under QEMU, independent host-side disk/hive/framebuffer verifiers, differential Windows VM oracle transcripts, and mutation testing.

The authoritative lists of runnable scenarios and pinned binaries live in **`tools/scenarios.toml`** and **`fixtures/manifest.toml`** — this document explains how the testing machinery works, not every individual scenario.

---

## Testing Philosophy

- **Unmodified Microsoft binaries are the primary ABI proof:** a routine called by `ntfs.sys`, `fastfat.sys`, `tcpip.sys`, `win32k*.sys`, or `cmd.exe` in a passing boot scenario does not get a redundant synthetic NK self-test.
- **Pure logic in `lib/` gets host unit tests:** anything independent of hardware (state machines, PE/PDB/REGF/GPT/FAT/compression parsers, lock/wait interleavings, layout probes) runs fast under `cargo test`.
- **Every bug fix starts with a failing test** that reproduces the bug before the fix lands.
- **No silent regressions:** golden verdict lists fail a boot if any test disappears or turns into a `SKIP`, non-golden `expect = "ok"` scenarios fail on any `SKIP` unless explicitly annotated `allow_skip = "winvm"` (without `NK_REQUIRE_WINVM=1`), `expect = "winpe-flat"` scenarios may skip only when annotated `allow_skip = "winpe"` (without `NK_REQUIRE_WINPE=1`), torn protocol markers (`NK-TEST`, `NK-VERIFY`, `NK-CLOCK-MARK`, `NK-OS-BOOT`) always fail the run, and every test group enforces zero pool, frame, and object-namespace leaks.
- **Hardening is decoupled from bring-up:** soak runs, mutants, failure-path injection, and arm64 mirror runs execute on tagged snapshots and milestones rather than blocking feature bring-up.

---

## The Gates

```mermaid
flowchart LR
    GF["make gate-fast<br/>(every commit)"] -->|"fmt · unsafe-check · clippy (x64)<br/>cargo test · unwind-check (x64) · changed x64 boots"| OK1["GATE-FAST-OK"]
    G["make gate<br/>(merged tip / x64 CI)"] -->|"same + clippy-arm<br/>all x64 ok-scenarios + changed neg-scenarios"| OK2["GATE-OK"]
    GARM["make gate-arm<br/>(arm64 CI)"] -->|"unsafe-check · clippy-arm · native arm64 cargo test<br/>all arm64 gate scenarios · unwind-check-arm"| OKA["GATE-ARM-OK"]
    GFULL["make gate-full<br/>(nightly / milestones)"] -->|"all checks + all x64 & arm64 scenarios<br/>+ unwind-check-arm + unwind-audit"| OK3["GATE-FULL-OK"]
```

`tools/gate.sh` runs each gate's steps (overlapping host tests with QEMU boots) and stops at the first failure. Changed-file selection compares the working tree against `updates` (override with `GATE_BASE=<commit>`) for `gate-fast`, or `target/gate-passed` for `gate`; in CI (`.github/workflows/ci.yml`), `check-x64` builds and validates x86-64 once then fans out 4 parallel `boot-x64` shards (`--shard 1/4..4/4` at `JOBS=2`, no Rust toolchain on boot shards) while `gate-arm` runs in parallel on `ubuntu-24.04-arm`, all with cached fixtures and `NK_REQUIRE_FIXTURES=1`.

| Target | Purpose | Gated? |
| --- | --- | --- |
| `make test` | Host unit tests for `lib/` (including WDK/PDB layout checks) and `tools/` | All gates |
| `make unsafe-check` | Enforce `doc/BOUNDARIES.md` and `doc/LOCKING.md` structural invariants, TCB manifest, and boundary allowlists | All gates |
| `make check` / `make check-arm` | Boot the canonical scenario on x86-64 / arm64 | `check` in all; `check-arm` in full |
| `make unwind-check` / `unwind-check-arm` | Verify every kernel code symbol has `.pdata` or an allow-list entry (`unwind-check` checks both default and `--os` x86-64 builds) | x64 in all; arm64 in full |
| `make ledger-check` | Verify `ledger/` matches the last canonical boot's export list (`ledger-check-x86` / `ledger-check-arm` per arch) | `batch`, `arm`, `full` |
| `make soak` | Repeat the soak tier on an overloaded host (2× host vCPUs) to expose SMP races | Hardening |
| `make mutants` | Verify deliberate one-line kernel breaks fail their target test | Hardening |
| `make coverage` | Measure `lib/` line coverage (`cargo-llvm-cov`, 95% target) | Hardening |
| `make oracle` | Re-record Windows 10 VM transcripts (`oracle/*.txt`) | On oracle changes |

**Strict fixture flags:**
- `NK_REQUIRE_FIXTURES=1` — fail closed instead of skipping if any required symbol-server fixture, WDK ABI probe table (`lib/ntabi/probe.rs`), PDB (`lib/ntabi/pdb.rs`), or syscall-table DLL (`tools/svctable.py`) is missing. `make test-arm` sets `NK_FIXTURES_ARCH=aarch64` so arm64-only CI runs require arm64 fixtures while skipping x64-only PDB/DLL checks; `tools/mkesp.py` scopes missing-fixture detection (`degraded`) strictly to the target architecture's boot files.
- `NK_REQUIRE_WINVM=1` — fail instead of skipping if locally extracted Windows data files (`~/.cache/nk/extracted/`, produced by `python3 tools/extract_winvm_data.py`) are absent (required for full Win32/GUI/console milestone proof).
- `NK_REQUIRE_WINPE=1` — fail instead of skipping if no licensed WinPE/WinRE WIM (`NK_WINPE_WIM` or `~/.cache/nk/winpe/Winre.wim`) is available for `x86_64-winpe-flat` (flat-boot WinPE end-to-end DHCP/ICMP/FAT32 proof).
- `NK_REQUIRE_WIN10=1` — fail instead of skipping if no installed Windows 10 image (`NK_WIN10_IMAGE` or `~/.cache/nk/winvm/base.qcow2`) is available for `x86_64-win10-ntfs` (installed NTFS boot checkpoint).

---

## Boot Harness & Verifiers

`tools/boot_test.py` builds a fresh EFI system partition (`tools/mkesp.py`) per scenario in `target/qemu/<scenario>/`, boots QEMU (KVM on x86-64 and native arm64 hosts when `/dev/kvm` is accessible unless `NO_KVM=1`; TCG emulation otherwise), captures serial output, and judges the result (`tools/judge.py`). Multi-boot scenarios (`cmdline2`) run a second boot against the same persisted data disk to verify unclean crash-replay recovery.

### Kernel Verdict Protocol & Resource Leak Checks
Kernel self-test groups (`kernel/selftest/`) emit structured serial markers:

```
NK-TEST-PLAN <n>                 expected verdict count
NK-TEST <name>:OK | FAIL | SKIP
NK-VERIFY <msg>                  driver contract violation (always fails run)
NK-TEST-COMPLETE pass=<n> fail=0 skip=<n>
```

Before and after every test group (and across every driver load/unload cycle), the runner compares kernel pool blocks/bytes, physical frames, and object-namespace entries — any mismatch emits `NK-TEST leak:FAIL`. Out-of-memory failure paths are tested by counting heap allocations on the current thread (`kernel/rt.rs`) and replaying the call with each allocation refused in turn.

### Scenario Capabilities (`tools/scenarios.toml`)
Each scenario declaratively configures:
- **Command line (`cmdline` -> `\NK\cmdline.txt`):** `test=<group,...>`, `debug=on`, `trace=on`, `smp=<n>`, etc.
- **Registry overlays (`registry`):** text overlays from `fixtures/registry-*.txt` layered on top of `\NK\SYSTEM` at boot (e.g., storage, volumes, mount, fat, ntfs, clfs, fsrec, crypto, net, win32, ramdisk).
- **Expected outcome (`expect`):** `ok` (all verdicts pass, golden list intact, zero `NK-VERIFY`), `bugcheck` (must stop with `match = "..."`), or `fail` (negative test that must fail a specific check).
- **Attached hardware & host peers:**
  - **Disks (`tools/datadisk.py`, `tools/fatdisk.py`, `tools/ntfsdisk.py`):** AHCI, NVMe, or PCIe-root-port-bridged NVMe (`nvme-bridge`) raw/FAT32/NTFS GPT/MBR images built unprivileged (`mtools`, `mkfs.ntfs`, `ntfscp`, `sfdisk`) and independently verified *after* QEMU exits using `fsck.fat`, `ntfsfix -n`, `fls`, `ntfscat`, `$LogFile` `RSTR` dirty/clean checks, and REGF hive validators.
  - **Networking (`-netdev stream`):** offline host Python peers (`ndis-echo`, `tcpip-peer`, `winsock-peer`) validating raw Ethernet, ARP/ICMP, and TCP/UDP traffic.
  - **Hotplug, Serial, Display & Input (QMP):** COM2 Unix-socket loopback, QMP xHCI USB keyboard hot-attach/surprise-remove/reattach, and QMP `send-key` + `screendump` calibrated 8×16 glyph verification (`tools/screendump.py`) for interactive `conhost.exe` + `cmd.exe`.

The untouched WinPE WIM scenario supports Windows Setup media. If
`winpeshl.exe` launches Setup, the harness opens its Shift+F10 diagnostic
prompt and runs the WIM's stock `startnet.cmd`. On media that starts the
script itself, the harness waits for the NIC. It verifies the installed
driver, DHCP and ICMP, a RAM-disk write, and guest power-off.
Keep `miss` in any `trace=` override so the harness can observe Setup and
its command prompt.
[Windows Setup command-line options](https://learn.microsoft.com/windows-hardware/manufacture/desktop/windows-setup-command-line-options?view=windows-10)

### Hang Detection & Diagnostics

QEMU runs in its own session and is killed on every exit path. Passing runs delete their temporary directory (keep with `KEEP=1`); failing runs preserve `target/qemu/<scenario>/serial.log` and, on timeout, dump every CPU's registers (`hang-registers.txt`) and inject an x86-64 NMI so the kernel prints its live state. If emulated UEFI firmware hangs before `nkload` prints its first line, the harness archives `firmware-hang.*` and retries once; any hang after `nkload` starts is an immediate failure.

A user-mode process that stops making progress fails nothing, so no miss names it. `trace-image=<image name>` on the command line (`kernel/debug/calltrace.rs`) writes a `sys-wait:` line for each system call that a thread of that image has been in for five seconds: the service, its first four arguments, and the words of the caller's stack that point into images, as `image+offset`. A `sys-wait-text:` line follows for each string of text that stack points to (what a message box says). Calls that return sooner write nothing, so the boot keeps its pace, except the few that say what the process is about to do (a thread created, the process ended, a hard error or an exception raised): each writes a `sys-call:` line as it enters, and the thread's next few calls write `sys-next:` lines, each followed by a `sys-ret:` line with what the call returned. `trace-call=<service>` (`NtAlpcAcceptConnectPort`) adds one service to those few. With `trace=miss`, every exception raised in a user thread writes its stack as a `user-exc-stack:` line (on x86-64 after its `user-exc:` line; arm64 writes no such line), and where the process's images are mapped (`user-exc-images:`) if it was raised at an address in none of them.

A driver that stops the system over a service that failed names neither the service nor its status. `trace=zw` (`kernel/syscall/mod.rs`) writes a `zw-miss:` line for each `Zw*` service that a driver called and that returned a status `NT_SUCCESS` refuses (an error or a warning): the process it was called in, the service, the status.

A thread stuck in a driver behind a lock names nobody. `trace=lock` (`kernel/executive/resource.rs`) writes an `ex-wait:` line for every five seconds a thread has waited for an executive resource: the waiter, the resource, the access it wants, and the process, thread, state, and first wait object of the owner then, followed by `ex-owner-stack:` with the owner's kernel stack when it is not running. With `trace=miss`, any process entering `NtRaiseHardError` or `NtTerminateProcess` with an error status also writes a `sys-call:` stack line so fail-fast and stowed-exception exits name their caller without a separate `trace-image=` boot.

With `trace=miss`, an `NtAccessCheck` that does not succeed writes an `se-access:` line (`kernel/security/access.rs`), then who was refused and by what: `se-access-token:` with the client token's user and its groups with their attributes, and an `se-access-ace:` line for each entry of the DACL it was checked against.

Harness knobs: `BOOT_TEST_TIMEOUT`, `QEMU_SMP`, `QEMU_MEM`, `NO_KVM=1`, `JOBS`, `KEEP=1`. Without `JOBS`, a tier's boots share the host's processors by the widest guest that fits the host, and a guest with more processors than the host has runs alone after the rest (`tier_passes` in `tools/boot_test.py`). Run a single scenario with `python3 tools/boot_test.py <scenario>`.

---

## Fixtures, Oracle, Mutants & Unwind Checks

- **Fixtures (`fixtures/manifest.toml`):** Every Windows binary (from Microsoft's symbol server) and WDK sample/conformance driver (built in [nk-fixtures](https://github.com/jgarzik/nk-fixtures), never patched for NK) is fetched into `target/fixtures/` and verified by SHA-256.
- **Windows Oracle (`oracle/`):** Request scripts (`oracle/<name>.script`) and conformance drivers (`nkc-*.sys`) replay identically on a pinned Windows 10 19045.2006 VM (`tools/oracle.py`) and on NK, diffing status, byte counts, and every output byte including `0xEE` poison fills ([oracle/README.md](../oracle/README.md)). Transcripts record script and driver hashes (`tools/test_oracle.py` catches drift).
- **Mutation Testing (`tools/mutants/`):** `make mutants` (`tools/mutants.py`) applies one-line kernel breaks in parallel temporary `git worktree` checkouts under `target/mutant-worktrees/` (defaulting to thin LTO with automatic full-LTO retry on survival) and requires each mutant's designated test to fail.
- **Unwind Coverage (`tools/unwind_coverage.py`):** Reads `nkkrnl.exe` and `nkkrnl.map` to guarantee every non-leaf code symbol has a PE `.pdata` unwind entry or an explicitly justified entry in `tools/unwind/<arch>.txt`.
- **Release Images (`make dist`):** Builds and boots one driver-free UEFI image per architecture into `target/dist/` with checksums.
