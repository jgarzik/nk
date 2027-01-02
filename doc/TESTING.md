# Testing

Windows 10 (10.0.19045.2006) defines expected behavior. NK combines host unit
tests, compile-time ABI/PDB verification, unmodified Microsoft binaries
booted under QEMU, offline disk/hive/framebuffer verifiers, differential
Windows VM oracle transcripts, and mutation testing.

The authoritative lists of scenarios and pinned binaries live in
`tools/scenarios.toml` and `fixtures/manifest.toml`.

## Testing philosophy

- **Unmodified Microsoft binaries are the primary ABI proof:** a routine
  called by an inbox Microsoft driver in a passing boot scenario gets no
  redundant synthetic NK self-test.
- **Pure logic in `lib/` gets host unit tests:** anything hardware-independent
  (state machines, binary parsers, lock/wait interleavings, layout probes)
  runs under `cargo test`.
- **Every bug fix starts with a failing test** that reproduces the bug before
  the fix lands.
- **No silent regressions:** golden verdict lists fail a boot if any test
  disappears or turns into `SKIP`; non-golden `expect = "ok"` scenarios fail
  on any unexpected `SKIP`; torn protocol markers always fail; every test
  group enforces zero pool, frame, and object-namespace leaks.
- **Hardening is decoupled from bring-up:** soak runs, mutants, failure-path
  injection, and arm64 mirror runs execute on tagged snapshots and milestones.

## Gates

```text
make gate-fast  (every commit)  -> GATE-FAST-OK
  fmt · unsafe-check · clippy · test · unwind · changed x64 boots
make gate       (merged tip/CI) -> GATE-OK
  + clippy-arm · all x64 ok boots · changed neg boots · ledger-check-x86
make gate-arm   (arm64 CI)      -> GATE-ARM-OK
  unsafe-check · clippy-arm · arm64 test · arm64 boots · unwind · ledger
make gate-full  (milestones)    -> GATE-FULL-OK
  all checks + all x64 & arm64 boots + unwind-audit
```

`tools/gate.sh` overlaps host tests with QEMU boots and stops at the first
failure. Changed-file selection compares against `updates` (`GATE_BASE`
overrides) for `gate-fast` or `target/gate-passed` for `gate`. In GitHub CI
(`.github/workflows/ci.yml`), `check-x64` validates and builds once, then
fans out four parallel `boot-x64` shards while `gate-arm` runs on
`ubuntu-24.04-arm`, all with `NK_REQUIRE_FIXTURES=1`.

| Target | Purpose | Gated |
| --- | --- | --- |
| `make test` | Host unit tests for `lib/` (including WDK/PDB checks), `boot/logic/` and `tools/` | All gates |
| `make unsafe-check` | Enforce [BOUNDARIES.md](BOUNDARIES.md) and [LOCKING.md](LOCKING.md) invariants | All gates |
| `make check` / `check-arm` | Boot canonical scenario on x86-64 / arm64 | `check` in all; `check-arm` in full |
| `make unwind-check` / `-arm` | Verify every kernel code symbol has `.pdata` or an allowlist entry | x64 in all; arm64 in arm/full |
| `make ledger-check` | Verify `ledger/` matches the canonical boot's export list | `batch`, `arm`, `full` |
| `make soak` | Repeat soak tier at 2× host vCPUs to expose SMP races | Hardening |
| `make mutants` | Verify one-line kernel breaks fail their target test | Hardening |
| `make coverage` | Measure line coverage of `lib/`, `boot/logic/` and `tools/pdb/` (`cargo-llvm-cov`, 95% target) | Hardening |
| `make oracle` | Re-record Windows 10 VM transcripts (`oracle/*.txt`) | On oracle changes |

**Strict fixture flags:**

- `NK_REQUIRE_FIXTURES=1` fails closed if any required symbol-server fixture,
  WDK probe table, PDB, or syscall DLL is missing (`make test-arm` sets
  `NK_FIXTURES_ARCH=aarch64` to skip x64-only PDB/DLL checks).
- `NK_REQUIRE_WINVM=1`, `NK_REQUIRE_WINPE=1`, and `NK_REQUIRE_WIN10=1` fail
  instead of skipping when local licensed Windows/WinPE files are absent.

## Boot harness and verifiers

`tools/boot_test.py` builds a fresh ESP (`tools/mkesp.py`) in
`target/qemu/<scenario>/`, boots QEMU (KVM when usable unless `NO_KVM=1`,
otherwise TCG), captures serial output, and judges results (`tools/judge.py`).
Multi-boot scenarios (`cmdline2`) reboot against the same data disk to prove
unclean crash replay.

### Verdict protocol and leak checks

Kernel self-test groups emit structured serial markers:

```text
NK-TEST-PLAN <n>                 expected verdict count
NK-TEST <name>:OK | FAIL | SKIP
NK-VERIFY <msg>                  driver contract violation (always fails run)
NK-TEST-COMPLETE pass=<n> fail=0 skip=<n>
```

Before and after every test group (and driver load/unload cycle), the runner
compares kernel pool blocks/bytes, physical frames, and namespace entries —
any mismatch emits `NK-TEST leak:FAIL`. OOM failure paths replay calls while
failing each allocation in turn (`kernel/rt.rs`).

### Scenario capabilities (`tools/scenarios.toml`)

Scenarios declaratively configure command lines (`\NK\cmdline.txt`), registry
overlays (`fixtures/registry-*.txt`), expected outcomes (`ok`, `bugcheck`,
`fail`), disks (AHCI, NVMe, PCIe-bridged NVMe verified offline by `fsck.fat`,
`ntfsfix -n`, `fls`, `ntfscat`, `$LogFile` checks, and REGF parsers), offline
Python network peers (`-netdev stream`), and QMP hotplug/serial/USB-HID
display verification (`tools/screendump.py`).

The untouched WinPE WIM scenario supports Windows Setup media: if
`winpeshl.exe` launches Setup, the harness opens Shift+F10 and runs
`startnet.cmd`; on media that runs it directly, the harness waits for the NIC
and verifies driver install, DHCP, ICMP, RAM-disk writes, and guest power-off
(keep `miss` in any `trace=` override so the harness can observe Setup; see
[Windows Setup command-line options](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-command-line-options?view=windows-10)).

### Hang detection and runtime tracing

QEMU runs in its own session and is killed on every exit path. Failing runs
keep `target/qemu/<scenario>/serial.log` and `serial.times`, the arrival time
in seconds of each of its lines (keep passing runs with `KEEP=1`),
and on timeout dump every CPU's registers (`hang-registers.txt`) and inject
an x86-64 NMI (whose `bugcheck_hang` stop emits `HANG-THREAD` lines with each
live thread's state, wait object, and saved kernel stack). A firmware hang
before `nkload` prints retries once; any hang after `nkload` starts fails
immediately.

Built-in diagnostic command-line flags for stuck or failing boots:

- `trace-image=<name>` (`kernel/debug/calltrace.rs`): logs syscalls blocked
  over 5 s (`sys-wait:` + stack symbols + referenced strings), plus lifecycle
  calls (`sys-call:`/`sys-next:`/`sys-ret:`); `trace-call=<service>` adds one
  extra service.
- `trace=miss`: logs user exceptions (`user-exc:`/`user-exc-stack:`), failing
  `NtRaiseHardError`/`NtTerminateProcess` stacks, and failed `NtAccessCheck`
  token/DACL details (`se-access*`).
- `trace=zw`: logs every driver `Zw*` call returning a non-success status
  (`zw-miss:`).
- `trace=lock`: logs threads waiting over 5 s on an `ERESOURCE` (`ex-wait:` +
  `ex-owner-stack:`).

Harness knobs: `BOOT_TEST_TIMEOUT`, `QEMU_SMP`, `QEMU_MEM`, `NO_KVM=1`,
`REQUIRE_KVM=1`, `JOBS`, `KEEP=1`. Run one scenario with
`python3 tools/boot_test.py <scenario>`.

## Fixtures, oracle, mutants, and unwind checks

- **Fixtures (`fixtures/manifest.toml`):** Windows binaries from Microsoft's
  symbol server and WDK conformance drivers from
  [nk-fixtures](https://github.com/jgarzik/nk-fixtures), verified by SHA-256.
- **Windows oracle (`oracle/`):** Request scripts and conformance drivers
  replay identically on Windows 10 19045.2006 and NK, diffing status, byte
  counts, and `0xEE`-poisoned buffers ([oracle/README.md](../oracle/README.md)).
  `oracle/user/*.txt` are the transcripts `nkt.exe` wrote on Windows, started
  by `oracle/user/run-native.ps1`; the ones named for a mode (`--hard-error`, `--locale`)
  were recorded as SYSTEM.
- **Mutation testing (`tools/mutants/`):** `make mutants` applies one-line
  breaks in temporary git worktrees and requires each mutant's target test to
  fail.
- **Unwind coverage (`tools/unwind_coverage.py`):** Verifies every non-leaf
  kernel code symbol has a PE `.pdata` entry or an allowlist entry in
  `tools/unwind/<arch>.txt`.
- **Release images (`make dist`):** Builds and boots one driver-free UEFI
  image per architecture into `target/dist/` with checksums.
