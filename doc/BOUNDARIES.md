# Kernel Boundaries & `unsafe` Standards

Canonical rules for every trust, ABI, and hardware boundary in NK. All kernel code, future sessions, and agents follow this document (with lock ranks & atomics in [`doc/LOCKING.md`](LOCKING.md)).

## Architecture: Four Boundaries, Safe Interior

Every crossing converts raw/untrusted inputs into Rust types **once at the edge**; interior code is ordinary safe Rust (`#![deny(unsafe_code)]` in `kernel/`, `#![forbid(unsafe_code)]` in `lib/`).

| Surface | Entry / Owner | Boundary Conversion | Mechanical Enforcer (`tools/unsafe_audit_gate.py`) |
| --- | --- | --- | --- |
| **Ring 3 Syscalls (`CHECKED`)** | `register_services!` (`kernel/syscall/mod.rs`) -> `kernel/<subsys>/syscalls.rs` | Compiler-sealed `Requestor<'s>` + linear `#[must_use]` `User*<'s>` -> owned `FromBytes`/`IntoBytes` captures, `IoBuffer`, `Granted<T, R>`, `NtResult`. | `syscall-adapter-boundary`, `syscall-adapter-lints` (`deny(unsafe_code)` + 5 totality lints), `user-wrapper-confinement`, `requestor-forge-gadget`, `mode_lowering == 0`, `ignored_user_params == 0`. |
| **WDK Driver DDI (`ASSUMED`)** | `kernel/export/` SMAP/IRQL thunks -> `kernel/<subsys>/exports.rs` (or `exports/`) | Discharge WDK pointer/IRQL contract once at `extern "C"`; pass `ObRef<T>`, `ForeignSlice`, `DrvIrp`/`StackLoc`/`DevPtr`, or `capture::ddi` into typed Rust interiors. | `export-adapter-boundary`, `ddi-capture-confinement`, `requestor-fabrication-confinement`, `interior_export_calls == 0`, `io_raw_deref_allowlist == []`, build-time `.exp` safety check. |
| **Hardware & Shared Pages (`HARDWARE`)** | `kernel/arch/`, `kernel/hal/`, `kernel/memory/io.rs`, `kernel/kcore/kuser.rs` | Bounded `Mmio<'a>` / compile-time `MmioRegion<const SIZE: usize>`, `IoMapping`, `PciPorts`, `hal::dma` (`Pa`-owned), `KuserShared`. Never raw pointer arithmetic on MMIO or `KUSER_SHARED_DATA`. | `volatile-confinement`, `asm-confinement`, `arch-cfg` (`cfg(target_arch)` in `arch/` only), `set-irql-confinement`. |
| **User-Memory Leaves (`USER_MEM`)** | `kernel/memory/user.rs`, `kernel/syscall/capture.rs` (`UserHalf`) | SMAP/PAN fault-protected copy on **any** user-range VA (`< USER_PROBE_ADDRESS`), even in `KernelMode`; `PreviousMode` decides only whether to probe. | `memory-user-confinement` (irreducible leaves only), `user-half-confinement`. |
| **Interior (`CONSTRUCTED`)** | `lib/` crates + `kernel/<subsys>/*.rs` | Safe Rust + RAII owners (`ObRef`, `KernelHandle`, `PoolBox`/`PoolVec`, `OwnedFrames`, `KernelMapping`, `ResourceGuard`, `PushLockExclusiveGuard`, `CriticalRegionGuard`, `KernelPort`, `KernelFile`). | `zero-unsafe-deny`, categorized `tools/unsafe_tcb.txt`, `s1-shape == []`, all raw pool/frame/map/handle/ob_ref/thread/process/region/pushlock checks locked at `0`. |

---

## Binding Rules

1. **Safe is sound.** No safe function, method, or trait impl may cause UB for any safe-constructible input. Raw pointers or integer addresses in safe signatures are opaque keys (compared/table-validated, never dereferenced or freed). Never free behind a live `&T`.
2. **Types carry invariants.** Every type with an `unsafe` constructor or ownership invariant documents `# Invariants`, keeps fields private, preserves invariants across all safe methods/derives, encodes lifetimes/ownership, and offers no safe lowering back to the raw value (`unreachable_pub = "deny"`, `missing_invariants == 0`, `dot_body == 0`).
3. **Crossing values are plain data.** Ring 3 reads implement `FromBytes`; writes implement `IntoBytes` (all bit patterns valid, zero uninitialized padding, **never** raw pointers — use `UserVa`/`Handle`). Enforce with `nk-pod` compile-time layout assertions and `compile_fail` doctests.
4. **Foreign memory has no Rust references.** Never form `&T`, `&mut T`, or `&[T]`/`&mut [T]` over Ring 3, driver-writable, foreign-process, or firmware memory (`clippy.toml` forbids `slice::from_raw_parts{,_mut}` and `mem::zeroed`). Use:
   - owned copies (`Pod` / `capture`),
   - `ForeignSlice`/`ForeignSliceMut` (`kernel/foreign.rs`) with `nk_pod::{ByteSource, ByteSink}`,
   - assembly byte leaves (`arch::bytes::*`) or `memory::user::*`,
   - typed `Field<Prefix, T>` offset tokens / `Opaque<T>` / role views (`DrvIrp`, `StackLoc`, `DevPtr`), or
   - scoped `&Atomic*` over a single driver-shared ABI word (never stored).
   Release locks and owned heap allocations before touching caller memory.
5. **Driver callbacks enter only through `kcore::seh::call`; crossed frames own no uncovered `Drop`.** Raw `transmute` into `extern "C" fn` is forbidden outside `kernel/kcore/seh.rs` (`DriverFn` + `transmute_allowlist`). Because NK ships `panic = "abort"`, any frame an SEH exception can unwind across must cover live destructors with `kcore::seh::drop_on_unwind`, `Guard::Undo`, or `kcore::seh::call_base` (enforced by `make unwind-audit`, zero allowlist entries).
6. **Hardware discipline (Linux `rust/kernel/io.rs` model).**
   - Prefer compile-time-bounded `MmioRegion<const SIZE: usize>` (zero runtime bounds checks on hot paths; checked at compile time via `const` offset + alignment assertions) or lifetime-bound `Mmio<'a>` over raw volatile pointers.
   - All `KUSER_SHARED_DATA` accesses go through `kcore::kuser::KuserShared`.
   - DMA buffers own physical frames (`Pa` / `hal::dma::{ContigBuffer, UncachedCommon, MapRegisters}`) with explicit coherency/IOMMU mapping.
   - Raw `read_volatile`/`write_volatile` and `asm!` are confined to explicit hardware/ABI leaves.
7. **Paired operations are scoped.** Use lock-owning wrappers, `#[must_use]` `!Send` `Drop` guards (`InterruptsOff`, `Raised`, `CriticalRegionGuard`, `GuardedRegionGuard`), closure scopes (`with_attached_process` -> `Attached<'a>`, `firmware_call`), non-`Copy` witnesses (`CurrentThread`, `CurrentProcess`), RAII owners (`ObRef`, `KernelHandle`, `PoolBox`/`PoolVec`, `OwnedFrame(s)`, `KernelMapping`, `TlbBatch`, `IoMapping`, `KernelPort`, `KernelFile`), and scalar newtypes (`Pa`, `Pfn`, `PageCount`, `FileOffset`, `Vbn`/`Lbn`).
8. **User-reachable code is total and fallibly allocated.** Never panic, slice unchecked, overflow unchecked, or allocate infallibly on Ring 3 paths (`clippy.toml` forbids infallible `with_capacity`; use `Pool*` / `rt::try_*`). All untrusted parsers (`lib/pe`, `lib/acpi/{dmar,ivrs,iort}.rs`, `lib/registry/regf.rs`, `lib/security/ci.rs`, `lib/memory/{probe,vad,reloc,image}.rs`, `lib/rtl/{format,scan,message,version}.rs`, `kernel/syscall/capture.rs`) and all `kernel/*/syscalls.rs` deny `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, and `arithmetic_side_effects`.
9. **Justify every `unsafe`.** No `static mut`. Every `unsafe` block has a concrete `// SAFETY:` comment (`multiple_unsafe_ops_per_block = "deny"`); every `unsafe fn` has `# Safety`; every `unsafe impl Send`/`Sync` justifies each field. `"per the contract"` is legal only at an `extern` boundary edge forwarding a documented WDK/ABI precondition — never inside a safe function.
10. **Confine & categorize the TCB.** Every zero-`unsafe` production file carries `#![deny(unsafe_code)]` (or `#![forbid(unsafe_code)]` in `lib/`). Every production `kernel/` file containing `unsafe` is listed in `tools/unsafe_tcb.txt` with its irreducible category (`arch-hw`, `export-boundary`, `syscall-boundary`, `mm-alloc`, `sync-seh`, `abi-view`, `foreign-abi`). Atomics follow [`doc/LOCKING.md#atomics-rule`](LOCKING.md#atomics-rule).

---

## Performance Discipline at Boundaries

- **Zero-cost static checks:** Use `MmioRegion<SIZE>` const offsets, `#[inline(always)]` on thin newtype/view wrappers, and `Field<Prefix, T>` so safety compiles away to identical machine code.
- **Single-fetch capture:** Read each Ring 3 / driver-writable field once into a local or owned buffer — prevents TOCTOU and eliminates redundant SMAP/copy traffic.
- **Zero-copy streaming where NT requires it:** Use `IoBuffer` (for MDL/direct/buffered IRP handoff), `ForeignSlice`/`ByteSource`/`ByteSink` (zero-staging compression/crypto), and `DeferredIosb`/`DeferredUserOut` (async completion writeback).

---

## Agent & Contributor Checklist

Before writing or editing kernel code:
1. **New syscall?** Add to `register_services!` and implement the adapter in `kernel/<subsys>/syscalls.rs` (`#![deny(unsafe_code)]` + 5 totality lints). Keep `User*` out of interior files.
2. **New WDK driver export?** Put the `extern "C"` entry in `kernel/<subsys>/exports.rs` (or `exports/`), list it in `kernel/export/defs/<subsys>.exp` with accurate `unsafe`/IRQL/SMAP metadata, discharge raw pointers there, and call safe typed Rust interior functions.
3. **Touching hardware or `KUSER_SHARED_DATA`?** Use `MmioRegion<SIZE>`/`Mmio<'a>`, `PciPorts`, `hal::dma`, or `kcore::kuser::KuserShared` — never raw volatile pointers or scattered `cfg(target_arch)`.
4. **Pure algorithm or wire parser?** Put it in `lib/<crate>/` (`#![forbid(unsafe_code)]`) with host unit tests.
5. **Can the file stay safe?** Keep `#![deny(unsafe_code)]` on every file that doesn't hold an irreducible TCB leaf. Never grow `tools/unsafe_tcb.txt` or boundary allowlists in `tools/unsafe_ratchet.toml`.
6. **Verify:** Run `make unsafe-check` (`python3 tools/unsafe_audit_gate.py --base main`) and `make gate-fast` before every commit.
