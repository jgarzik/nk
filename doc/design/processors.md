# Processors, Interrupts & Time (`kcore`, `arch`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

Covers CPU topology discovery, secondary processor (AP) bring-up, per-CPU state (`PCR`/`PerCpu`), interrupt controllers, interprocessor interrupts (IPIs), clock ticks, interrupt-timing entropy folding, and extended FPU/SIMD/XSTATE context management. Device-specific interrupt routing (I/O APIC, MSI, `KINTERRUPT`) lives in [devices.md](devices.md); IRQL rules live in [LOCKING.md](../LOCKING.md).

- **Kernel implementation:** `kernel/hal/platform.rs`, `kernel/kcore/{percpu,ipi,entropy,time}.rs`, `kernel/arch/{x86_64,aarch64}/{cpu,smp,apic,clock,xstate}.rs`.

---

## Architecture & Flows

### SMP Bring-Up & Per-CPU Topology

```mermaid
flowchart LR
    MADT["ACPI MADT<br/>(hal::platform)"] --> ALLOC["Allocate PCR + PerCpu<br/>per CPU (max 64, 1 group)"]
    ALLOC --> START["Boot CPU (0) starts APs sequentially"]
    START -->|"x86-64"| X64["INIT + SIPI -> <1 MiB real-mode trampoline<br/>-> long mode on kernel CR3"]
    START -->|"arm64"| A64["PSCI CPU_ON (FADT method) -> MMU-off stub<br/>-> adopt TTBR1 & NK TTBR0"]
    X64 & A64 --> INIT["AP inits local APIC/GIC + clock<br/>-> enters CPU idle thread"]
```

Every AP must report back or the boot fails loudly (NK never silently degrades to a smaller processor count).

---

## Key Design Decisions & Invariants

- **PCR & `PerCpu` layout:** Each CPU owns a contiguous region starting with Windows' `KPCR`/`KPRCB` (reached via `GS` on x86-64, `x18`/`TPIDR_EL1` on arm64) followed immediately by NK's private `PerCpu` (LIFO held-lock stack `nk_kcore::Held`, per-CPU IRQL guard stack `nk_kcore::IrqlStack`, DPC queue, timer table, ready queues, interrupt-timing entropy state). CPU-local `PerCpu` lock/IRQL stacks are accessed solely through `&arch::InterruptsOff`-witnessed associated methods on `PerCpu`, and raw `kcore::irql::raise`/`lower` are `pub(in crate::kcore)` so subsystems always use RAII `irql::raise_to` / `irql::at` (wrapped in `seh::drop_on_unwind` across driver callbacks).
- **Interrupt controllers:**
  - **x86-64:** Prefers x2APIC when available; in xAPIC mode, masks interrupts across the high/low ICR register write pair so a nested ISR sending an IPI cannot clobber the destination mid-command. Legacy 8259 PICs and all unconfigured I/O APIC lines stay masked.
  - **arm64:** GICv3, matching redistributors by hardware affinity rather than table index.
- **IPIs & TLB shootdown (`kernel/kcore/ipi.rs`):** One IPI call runs system-wide at a time (IRQL 14, serialized by `CALL: SpinLock<IpiCaller>`); typed stack-data broadcasts use `ipi::call_ref<T: Sync>`, and any CPU silent for 5 seconds triggers a deadlock bugcheck. x86-64 uses IPIs for SMP TLB shootdown on unmap; arm64 relies on hardware-broadcast `TLBI` with explicit `dsb ish` barriers ([LOCKING.md](../LOCKING.md)). `KeIpiGenericCall` rendezvous all CPUs before invoking the driver callback simultaneously. On bugcheck, the stopping CPU halts all others via NMI (x86-64) or highest-priority SGI (arm64) so only one panic report prints.
- **Topology & cache helpers:** Single Windows processor group (up to 64 CPUs); `KeRegisterProcessorChangeCallback` records callbacks without firing (no CPU hot-add), and `KeFlushIoBuffers` is a barrier/no-op on cache-coherent DMA platforms.
- **Extended processor state (`kernel/arch/x86_64/xstate.rs`):** Detects `OSXSAVE`/`XSAVEOPT`/`AVX` via CPUID at boot and publishes `XSTATE_CONFIGURATION` and `ProcessorFeatures` into `KUSER_SHARED_DATA`. Every thread carries an inline 64-byte-aligned 1024-byte save area covering legacy x87/SSE (512 B) + XSAVE header (64 B) + AVX `YMMH` (256 B), using `XSAVE`/`XSAVEOPT`/`XRSTOR` when enabled and falling back to `FXSAVE`/`FXRSTOR` otherwise.
- **Timekeeping (`kernel/kcore/time.rs`):** A single monotonic hardware counter drives all clocks — TSC calibrated against the ACPI PM timer on x86-64, architectural generic timer on arm64. The 64 Hz tick interrupt (IRQL 13) recomputes tick count, interrupt time, and system time directly from the counter (never accumulating drift on delayed ticks) and updates `KUSER_SHARED_DATA` for inline WDK reads. Wall time seeds from UEFI `GetTime`.
- **Interrupt-timing entropy (`kernel/kcore/entropy.rs`):** Each CPU folds device-interrupt cycle counts into a 64-word ring buffer; `cng.sys` registers its callback once via `ZwSetSystemInformation(0x83)` and receives each half-buffer via DPC every 1,024 interrupts. Coordinated lock-free via a per-CPU atomic gate so ISRs skip a sample rather than spinning.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Processor groups | Single group (`<= 64` CPUs); multi-group affinity (`GROUP_AFFINITY` beyond group 0) is deferred to Phase 14. |
| Dynamic tick / tickless idle | Fixed 64 Hz clock tick always; no tickless idle or dynamic timer coalescing. |
| Extended XSTATE features | Supports x87, SSE, and AVX (`YMM`); AVX-512 / MPX / PKRU are not enabled. |
| CPU hot-add | Unsupported; processor set is fixed by ACPI MADT at boot. |

---

## Pointers

- Platform & IPI/time/entropy: `kernel/hal/platform.rs`, `kernel/kcore/{percpu,ipi,time,entropy}.rs`
- Architecture specifics: `kernel/arch/{x86_64,aarch64}/{cpu,smp,apic,clock}.rs`, `kernel/arch/x86_64/xstate.rs`
