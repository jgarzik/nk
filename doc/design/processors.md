# Processors, interrupts, and time (`kcore`, `arch`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

Covers CPU topology discovery, secondary processor (AP) bring-up, per-CPU
state (`KPCR`/`PerCpu`), interrupt controllers, interprocessor interrupts
(IPIs), clock ticks, interrupt-timing entropy folding, and extended FPU/SIMD/
XSTATE context management. Device interrupt routing lives in
[devices.md](devices.md); IRQL and lock rules live in
[LOCKING.md](../LOCKING.md). Topology logic lives in `lib/kcore/`; kernel and
CPU backends live in `kernel/kcore/`, `kernel/hal/platform.rs`, and
`kernel/arch/{x86_64,aarch64}/`.

## Architecture and flows

### SMP bring-up

```text
ACPI MADT (hal::platform)
  --> Allocate KPCR + PerCpu per CPU (up to 256 CPUs, 20 groups)
  --> Boot CPU 0 starts APs sequentially:
        x86-64 : INIT + SIPI -> <1 MiB real-mode trampoline -> kernel CR3
        arm64  : PSCI CPU_ON -> MMU-off stub -> adopt TTBR1 & NK TTBR0
  --> AP initializes local APIC/GIC + clock -> enters idle thread
```

If an AP fails to report online within the startup timeout, boot logs the
failure and continues with whichever processors came online.

## Design decisions and invariants

- **Unified x86-64 CPU policy (`kernel/arch/x86_64/cpu.rs`):** On x86-64, the
  BSP computes a single `CpuPolicy` from CPUID (`CR0.MP|NE`, `CR4.DE|MCE|PGE|
  OSFXSR|OSXMMEXCPT|SMEP|SMAP`, `EFER.SCE|NXE`, `PAT`, `SYSENTER` disable,
  and `TrapEntryMode::IdtSwapgs` for future FRED extensibility) and enforces
  it identically on both the BSP and every AP so machine checks (`#MC`) and
  debug extensions never depend on firmware-inherited register state.
- **`KPCR` and `PerCpu` layout:** Each CPU owns a contiguous block starting
  with Windows' `KPCR`/`KPRCB` (reached via `GS` on x86-64, `x18`/`TPIDR_EL1`
  on arm64) followed immediately by NK's private `PerCpu` (held-lock stack,
  per-CPU IRQL guard stack, DPC queue, timer table, ready queues, entropy
  state). Per-CPU lock/IRQL stacks are accessed only with an
  `&arch::InterruptsOff` witness, and callers raise IRQL strictly through
  RAII `irql::raise_to` / `irql::at`.
- **Interrupt controllers:** x86-64 prefers x2APIC and masks interrupts
  across xAPIC high/low ICR writes so nested ISRs cannot clobber the
  destination; legacy 8259 PICs and unconfigured I/O APIC lines stay masked.
  arm64 uses GICv3, matching redistributors by hardware affinity.
- **IPIs and TLB shootdown:** One IPI call runs system-wide at a time
  (IRQL 14, `Rank::Ipi`); any CPU silent for 5 seconds triggers a deadlock
  bugcheck. x86-64 shoots down TLBs via IPI; arm64 uses hardware-broadcast
  `TLBI` with explicit barriers ([LOCKING.md](../LOCKING.md)).
  `KeIpiGenericCall` synchronizes all CPUs before running the driver callback.
  On bugcheck, the stopping CPU halts peers via NMI (x86-64) or highest SGI
  (arm64).
- **Multi-group topology:** Supports up to 256 CPUs across up to 20 Windows
  10 processor groups (`groupsize=1..=64`, default 64), mapping active groups
  1:1 to NUMA nodes. Each CPU's `KPRCB` carries PDB-checked group fields;
  legacy single-group APIs stay scoped to Group 0 while group-aware affinity,
  thread-group, and interrupt APIs span all active groups. New user processes
  round-robin primary group across active groups.
- **Extended processor state (x86-64):** Detects `OSXSAVE`/`XSAVEOPT`/`AVX`
  at boot and publishes `XSTATE_CONFIGURATION` and `ProcessorFeatures` in
  `KUSER_SHARED_DATA`. Every thread carries a 64-byte-aligned 896-byte save
  area (`MAX_AREA_SIZE = 896`) covering x87/SSE, XSAVE header, and AVX `YMMH`,
  falling back to `FXSAVE`/`FXRSTOR` when `XSAVE` is absent.
- **Timekeeping:** One monotonic hardware counter drives all clocks (TSC
  calibrated against the ACPI PM timer on x86-64; architectural generic timer
  on arm64). The 64 Hz tick interrupt recomputes tick count, interrupt time,
  and system time directly from the counter (zero drift) and updates
  `KUSER_SHARED_DATA`. Wall time seeds from UEFI `GetTime`.
- **Interrupt-timing entropy:** Each CPU folds device-interrupt cycle counts
  into a 64-word ring buffer; `cng.sys` registers its callback once via
  `ZwSetSystemInformation(0x83)` and receives each half-buffer via DPC every
  1,024 interrupts through a lock-free per-CPU gate so ISRs never spin.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Processor groups and NUMA | Up to 256 CPUs across 20 groups with 1 NUMA node per active group; ACPI SRAT heterogeneous memory affinities are not parsed. |
| Dynamic tick / tickless idle | Fixed 64 Hz tick always; no tickless idle or timer coalescing. |
| Extended XSTATE features | x87, SSE, and AVX (`YMM`) only; AVX-512, MPX, and PKRU are not enabled. |
| CPU hot-add | Unsupported; processor set is fixed by ACPI MADT at boot (`KeRegisterProcessorChangeCallback` records callbacks without firing). |
