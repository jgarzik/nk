# Kernel boundaries and `unsafe` standards

Canonical rules for every trust, ABI, and hardware boundary in NK (with lock
ranks and atomics in [doc/LOCKING.md](LOCKING.md)).

## Four boundaries, safe interior

Every boundary converts raw or untrusted inputs into Rust types **once at the
edge**; interior code is safe Rust (`#![deny(unsafe_code)]` in `kernel/`,
`#![forbid(unsafe_code)]` in `lib/`).

| Surface | Entry / owner | Boundary conversion | Mechanical enforcement (`tools/unsafe_audit_gate.py`) |
| --- | --- | --- | --- |
| Ring 3 syscalls (`CHECKED`) | `register_services!` -> `kernel/<subsys>/syscalls.rs` | Sealed `Requestor<'s>` + linear `#[must_use]` `User*<'s>` -> owned `FromBytes`/`IntoBytes` values, `IoBuffer`, `Granted<T, R>`, `NtResult` | Adapter boundary, `#![deny(unsafe_code)]` + 5 totality lints, wrapper confinement, zero mode lowering or ignored params |
| WDK driver DDI (`ASSUMED`) | `kernel/export/` thunks -> `kernel/<subsys>/exports*` | Discharge WDK pointer/IRQL contract once at `extern "C"`; pass `ObRef<T>`, `ForeignSlice`, role views (`DrvIrp`, `StackLoc`, `DevPtr`), or `capture::ddi` inward | Export boundary, DDI capture confinement, zero interior export calls or raw IRP/device derefs, build-time `.exp` check |
| Hardware & shared pages (`HARDWARE`) | `kernel/arch/`, `kernel/hal/`, `memory/io.rs`, `kcore/kuser.rs` | Bounded `Mmio<'a>` / `MmioRegion<SIZE>`, `IoMapping`, `PciPorts`, `hal::dma` (`Pa`-owned), `KuserShared` | Volatile/asm/IRQL confinement, `cfg(target_arch)` confined to `arch/` |
| User-memory leaves (`USER_MEM`) | `kernel/memory/user.rs`, `syscall/capture.rs` (`UserHalf`) | SMAP/PAN fault-protected copy on any user-range VA (`< USER_PROBE_ADDRESS`), even in `KernelMode`; `PreviousMode` decides only whether to probe | User-memory leaf confinement |
| Interior (`CONSTRUCTED`) | `lib/` + `kernel/<subsys>/*.rs` | Safe Rust + RAII owners (`ObRef`, `KernelHandle`, `PoolBox`/`PoolVec`, `OwnedFrames`, `KernelMapping`, lock/region guards) | Zero-`unsafe` deny, categorized `tools/unsafe_tcb.txt`, zero raw pool/frame/map/handle/ref/process/region leaks |

## Binding rules

1. **Safe is sound.** No safe function, method, or trait impl may cause UB for
   any safe-constructible input. Raw pointers or integers in safe signatures
   are opaque keys (table-validated, never dereferenced or freed). Never free
   behind a live `&T`.
2. **Types carry invariants.** Every type with an `unsafe` constructor or
   ownership invariant documents `# Invariants`, keeps fields private,
   preserves invariants across all safe methods, encodes lifetimes/ownership,
   and offers no safe lowering back to the raw value.
3. **Crossing values are plain data.** Ring 3 reads implement `FromBytes`;
   writes implement `IntoBytes` (all bit patterns valid, zero uninitialized
   padding, never raw pointers — use `UserVa`/`Handle`). Enforced with
   `nk-pod` layout assertions and `compile_fail` doctests.
4. **Foreign memory has no Rust references.** Never form `&T`, `&mut T`, or
   `&[T]`/`&mut [T]` over Ring 3, driver-writable, foreign-process, or
   firmware memory (`clippy.toml` forbids `slice::from_raw_parts{,_mut}` and
   `mem::zeroed`). Use owned copies (`Pod` / `capture`), `ForeignSlice` with
   `ByteSource`/`ByteSink`, assembly byte leaves (`arch::bytes`),
   `memory::user`, typed offset tokens / `Opaque<T>` / role views, or scoped
   `&Atomic*` over a single driver-shared ABI word (never stored). Release
   locks and owned allocations before touching caller memory.
5. **Driver callbacks enter only through `kcore::seh::call`.** Raw `transmute`
   into `extern "C" fn` is forbidden outside `kernel/kcore/seh.rs`. Because NK
   ships `panic = "abort"`, any frame an SEH exception can unwind across must
   cover live destructors with `kcore::seh::drop_on_unwind`, `Guard::Undo`, or
   `kcore::seh::call_base` (enforced by `make unwind-audit`).
6. **Hardware discipline:** Prefer compile-time-bounded `MmioRegion<SIZE>` or
   lifetime-bound `Mmio<'a>` over raw volatile pointers. Route all
   `KUSER_SHARED_DATA` accesses through `kcore::kuser::KuserShared`. DMA
   buffers own physical frames with explicit coherency/IOMMU mapping. Confine
   raw volatile ops and `asm!` to hardware/ABI leaves.
7. **Paired operations are scoped.** Use lock-owning wrappers, `#[must_use]`
   `!Send` `Drop` guards (`InterruptsOff`, `Raised`, critical/guarded region
   guards), closure scopes (`with_attached_process`, `firmware_call`),
   non-`Copy` witnesses (`CurrentThread`, `CurrentProcess`), RAII owners, and
   typed scalar newtypes (`Pa`, `Pfn`, `PageCount`, `FileOffset`, `Vbn`/`Lbn`).
8. **User-reachable code is total and fallibly allocated.** Never panic, slice
   unchecked, overflow unchecked, or allocate infallibly on Ring 3 paths
   (`clippy.toml` forbids infallible `with_capacity`). All untrusted parsers
   in `lib/`, `kernel/syscall/capture.rs`, and all `kernel/*/syscalls.rs`
   deny `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, and
   `arithmetic_side_effects`.
9. **Justify every `unsafe`.** No `static mut`. Every `unsafe` block carries a
   concrete `// SAFETY:` comment (`multiple_unsafe_ops_per_block = "deny"`);
   every `unsafe fn` has `# Safety`; every `unsafe impl Send`/`Sync` justifies
   each field. `"per the contract"` is legal only at an `extern` edge
   forwarding a documented WDK/ABI precondition.
10. **Confine and categorize the TCB.** Every zero-`unsafe` production file
    carries `#![deny(unsafe_code)]` (or `#![forbid(unsafe_code)]` in `lib/`).
    Every `kernel/` file with `unsafe` is categorized in `tools/unsafe_tcb.txt`
    (`arch-hw`, `export-boundary`, `syscall-boundary`, `mm-alloc`, `sync-seh`,
    `abi-view`, `foreign-abi`). Atomics follow
    [`doc/LOCKING.md#atomics-rule`](LOCKING.md#atomics-rule).

## Performance discipline at boundaries

- **Zero-cost static checks:** Use `MmioRegion<SIZE>` const offsets,
  `#[inline(always)]` thin wrappers, and `Field<Prefix, T>` so safety compiles
  away.
- **Single-fetch capture:** Read each Ring 3 or driver-writable field once to
  prevent TOCTOU and redundant SMAP/copy traffic.
- **Zero-copy streaming where NT requires it:** Use `IoBuffer`, `ForeignSlice`
  with `ByteSource`/`ByteSink`, and `DeferredIosb`/`DeferredUserOut`.

## Contributor checklist

1. **New syscall:** Add to `register_services!` and implement the adapter in
   `kernel/<subsys>/syscalls.rs` (`#![deny(unsafe_code)]` + 5 totality lints).
   Keep `User*` out of interior files.
2. **New WDK export:** Put the `extern "C"` entry in `kernel/<subsys>/exports*`,
   list it in `kernel/export/defs/<subsys>.exp`, discharge raw pointers at the
   edge, and call safe typed Rust interior functions.
3. **Hardware or `KUSER_SHARED_DATA`:** Use `MmioRegion`/`Mmio`, `PciPorts`,
   `hal::dma`, or `KuserShared` — never raw volatile pointers or scattered
   `cfg(target_arch)`.
4. **Pure algorithm or wire parser:** Put it in `lib/<subsys>/`
   (`#![forbid(unsafe_code)]`) with host unit tests.
5. **Preserve safe files:** Keep `#![deny(unsafe_code)]` on every non-TCB file;
   never grow `tools/unsafe_tcb.txt` or `tools/unsafe_ratchet.toml`.
6. **Verify:** Run `make unsafe-check` and `make gate-fast` before every
   commit.
