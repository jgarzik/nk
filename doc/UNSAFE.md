# Unsafe code rules

Twelve invariants governing every `unsafe` block, `unsafe fn`, `unsafe trait`,
`unsafe impl`, and safe abstraction in NK. Each rule names its enforcer and
points to the design document that holds the mechanism.

1. **Safe is sound.** No safe function, method, or trait implementation can
   cause undefined behaviour for any arguments a safe caller can construct. A raw
   pointer, integer address, or `usize` in a safe signature is an opaque key
   (compared, stored, or verified against an NK-owned table), never
   dereferenced, freed, or turned into a reference. Never free an allocation
   behind a live `&T` (`dereferenceable` aliasing UB); take a raw pointer or
   consume `self` and end all borrows before freeing.
   - *Enforcer:* Rust type safety, `clippy::not_unsafe_ptr_arg_deref`, build-time
     `.exp` export validation in `lib/export` (`kernel/build.rs`, rejecting
     unannotated `safe` exports with raw pointer parameters unless marked
     `unsafe` or explicit `safe_key`), the widened S1-shape detector
     (`s1_allowlist`, empty at zero entries), and `safe_fn_raw_ptr` /
     `provenance` ratchets in `tools/unsafe_audit_gate.py` (zero interior
     `safe_fn_raw_ptr` across `kernel/` — only `extern "C"` ABI exports remain;
     `provenance` confined to irreducible hardware/syscall/tagged-pointer/driver
     edges).

2. **Types carry invariants.** Every type with an `unsafe` constructor or
   ownership invariant documents an `# Invariants` section next to the type,
   keeps its fields private, preserves its invariants across every safe method
   and derive, encodes the lifetime or ownership the invariant depends on, and
   exposes no safe conversion that lowers the type back to the raw value it
   replaced.
   - *Enforcer:* module privacy, workspace-wide `unreachable_pub = "deny"`
     (`Cargo.toml`), `tools/unsafe_audit_gate.py` (`missing_invariants` and
     `dot_body` both locked at `0`, `ObRef::body` removed), and
     `doc/design/objects.md`.

3. **Three boundaries, three dispositions.**
   - **Ring 3 (`CHECKED`):** validated once at `register_services!` or trap
     entry; carried into a dedicated safe, total `<subsys>/syscalls.rs` adapter
     as `Requestor<'s>` (bound to entry address space) and scoped `User*<'s>`
     handles, then converted into owned captures, `IoBuffer`, `Granted<T, R>`,
     and typed `NtResult` (`Result<NtSuccess, NtError>`) before crossing into
     subsystem interior code. All raw-pointer `User*` constructors are
     compiler-sealed to `pub(in crate::syscall)`. Mode is a `Requestor` or
     `PreviousMode`, never a raw integer (`mode_lowering == 0` across every
     production subsystem).
   - **Drivers (`ASSUMED`):** discharged at the `extern "C"` export by naming
     the WDK contract clause; carried inward as typed raw handles or `ObRef<T>`,
     never `&T` over driver-writable memory. Irreducible non-SSDT DDI /
     `METHOD_NEITHER` caller-memory reads/writes route through
     `syscall::capture::ddi` (confined to an explicit allowlist). Generated
     export thunks arm SMAP/PAN on entry (`arch::smap_enter` / `arch::smap_exit`,
     SMAP Stage 2) except for explicit `leaf` CRT/RTL routines, and assert
     declared WDK IRQL ceilings under `selftest`. A driver may hand a
     `KernelMode` request a pointer into user space that it has already probed,
     as Windows allows, so captures copy any user-range address with the
     fault-safe user copy whatever the mode (`copy_from_caller_raw`,
     `copy_to_caller_raw`, `capture::ddi::capture_sd`,
     `security::Copies::try_of_selected`); the mode decides only whether to
     probe.
   - **Interior (`CONSTRUCTED`):** invariants hold by type construction;
     ordinary safe Rust. Interior code never names `User*` / `KernelOnlyPtr` /
     `capture::Unsupported` wrapper types, never calls `syscall::nt::*` /
     `syscall::zw::*` or separated export shims, and uses typed kernel-only
     helpers instead of fabricating `Requestor::kernel()` on pure-kernel paths.
   - *Enforcer:* type visibility (`Requestor` and raw-pointer `User*`
     constructors private to `syscall`, private `kernel/export/shims.rs`,
     `#![deny(deprecated)]` on separated export shims with `#[allow(deprecated)]`
     restricted to generated thunks, non-lowering APIs), single-source
     `SyscallArg` service table with exact `argc` verification against
     `kernel/syscall/services.tsv`, `tools/unsafe_audit_gate.py`
     (`syscall-adapter-boundary`, `syscall-adapter-lints`,
     `user-wrapper-confinement`, `ddi-capture-confinement`,
     `memory-user-confinement`, `user-half-confinement`,
     `requestor-fabrication-confinement`, `requestor-forge-gadget`,
     `mode_lowering`, `ignored_user_params`, and `interior_export_calls`,
     with monotonic zero-stale allowlists in `tools/unsafe_ratchet.toml`),
     linear `#[must_use]` `User*` / `Unsupported` handles, `doc/design/image.md`,
     and `doc/design/syscalls.md`.

4. **Crossing values are plain data.** Values read from Ring 3 implement
   `FromBytes`; values written to Ring 3 implement `IntoBytes` (all bit patterns
   valid, zero uninitialised padding, no raw pointers or kernel addresses
   leaked — `IntoBytes` is deliberately not implemented for `*const T`/`*mut T`,
   requiring `UserVa` or `Handle` for user-visible pointers/handles).
   - *Enforcer:* compile-time layout and exact-type assertions in the `nk-pod`
     defining macros (plus host `compile_fail` doctests); `doc/design/syscalls.md`.

5. **Foreign memory has no references.** Memory a driver, Ring 3, another
   process, or firmware can mutate concurrently is never accessed through `&T`,
   `&mut T`, or Rust slices (`&[T]` / `&mut [T]`). Access uses four forms:
   owned copies via `Pod` / fallible capture, raw views (`ForeignSlice<'a, T>` /
   `ForeignSliceMut<'a, T>` in `kernel/foreign.rs`, passing `nk_pod::{ByteSource,
   ByteSink}` into pure `lib/` code), assembly byte leaves (`arch::bytes::{copy,
   move_, fill, compare, scan8, scan16}` for kernel-foreign bulk ops;
   `arch::seh::fault_copy` / `memory::user` for fault-protected Ring 3 access), or
   typed raw / `NonNull` intrusive pointers (`&raw const` / `&raw mut` /
   `Opaque<T>`). Single shared words follow the shared-word access policy
   (atomic vs lock-guarded, never mixed); the sole permitted Rust reference
   into foreign memory is `&Atomic*` over a driver-shared ABI word (such as
   `KSPIN_LOCK`, `EX_PUSH_LOCK`, `EX_RUNDOWN_REF`, or `RTL_RUN_ONCE`), scoped
   at most to the enclosing export call and never stored. Export frames
   release locks and owned heap allocations before touching caller memory.
   - *Enforcer:* `ForeignSlice` / `ByteSource` / `ByteSink` (including
     zero-staging streaming compression in `lib/rtl/compress.rs` and
     `kernel/rtl/compress.rs`), `lib/ntabi` typed
     `Field<Prefix, T>` offset tokens (checked for offset and byte size against
     PDB) and `nk_ntabi::etw` `Pod` wire structs, `Opaque<...>` for
     driver-shared inline storage (including `ExTimer` fields), shared
     intrusive `LIST_ENTRY` helpers (`executive::list`), workspace-root
     `clippy.toml` `disallowed-methods` (`core::slice::from_raw_parts{,_mut}`,
     `core::mem::zeroed`, preferring `nk_pod::zeroed()` / `Opaque::zeroed()`),
     role-typed I/O views and typestate (`FreshIrp`, `SyncWait`, `DrvIrp`,
     `CompletingIrp`, `StackLoc`, `DevPtr`, `DevExtPtr`) enforced by
     `io_raw_deref_allowlist` (empty at zero entries) in
     `tools/unsafe_audit_gate.py`, RAII MDL owners (`PagingMdl<N>`,
     `IoLockedMdl`), and `doc/LOCKING.md`.

6. **Driver code is entered through `kcore::seh::call` only.** Direct calls to
   driver function pointers and raw `transmute`s into `extern "C" fn` are
   forbidden outside `kernel/kcore/seh.rs`.
   - *Enforcer:* non-callable `DriverFn` callback handles and statement-scoped
     transmute check in `tools/unsafe_audit_gate.py`; `doc/design/exceptions.md`.

7. **Crossed frames own no uncovered destructor.** A Windows driver may raise a
   structured exception that unwinds across NK frames without running Rust
   destructors in those frames (violating Rust Reference `[undefined.runtime]`
   if any crossed frame owns a live destructor). Rust *can* emit `"C-unwind"`
   tables on UEFI targets, but NK ships with `panic = "abort"` because linking
   an unwinding crate against abort-built `core`, `alloc`, `compiler_builtins`,
   and the kernel binary is prohibited by `[link.unwinding.prohibited]`. Every
   frame an exception can cross therefore owns no uncovered `Drop` resource
   across a driver call; live guards and owners must be covered by
   `kcore::seh::drop_on_unwind`, `Guard::Undo`, or a non-unwinding
   `kcore::seh::call_base` (`Guard::Base`). Non-local transfers (`NtCallbackReturn`,
   thread termination) defer until Rust service frames return.
   - *Enforcer:* runtime guard-counter assertions in `kernel/kcore/seh.rs` (`call`,
     `drop_on_unwind`, `raise`, `fault`) and `kernel/kcore/thread.rs` (`exit`),
     compiler-derived FuncInfo audit (`make unwind-audit`, zero entries in
     `tools/unwind_audit_allowlist.toml`, wired into `make gate-full`), plus
     `doc/design/exceptions.md`.

8. **Paired operations are scoped.** Prefer locks that own their data (such as
   `hal::interrupt::STATE` owning `arch::LineController` and `hal::pci::CONFIG`
   owning `arch::PciPorts`/ECAM `Mmio`), `#[must_use]` `Drop` guards (`!Send`
   when CPU- or thread-affine, such as `arch::InterruptsOff` and `kcore::irql::Raised`),
   closure scopes (`arch::firmware_call`, `process::process::with_attached_process`
   yielding `!Send + !Sync` `Attached<'a>`), non-`Copy` witnesses (`arch::IrqMask`,
   `kcore::thread::CurrentThread`, `process::process::CurrentProcess` refusing DPC/ISR),
   capability and explicit-commit owners (`arch::PageTableRoot`, non-`Copy`
   `memory::stack::KernelStack`, aligned `arch::XSaveArea`, `memory::io::IoMapping`,
   `memory::{OwnedFrame, OwnedFrames}`, `memory::map::KernelMapping`, `memory::TlbBatch`, non-`Copy` `memory::cache::CacheSlot`,
   `#[must_use]` `memory::space::DetachedView`, `#[must_use]` `loader::Image`,
   `memory::pool::{PoolBox, PoolBlock, PoolArc, PoolVec}`,
   `kcore::apc::{CriticalRegionGuard, GuardedRegionGuard}`,
   `hal::dma::{MapRegisters, UncachedCommon, ContigBuffer}` (`Pa`-owned),
   `security::impersonate::{Worn, SuspendedImpersonation}`, `security::token::SubjectContext`,
   `object::security::SdRef`, `object::{ObRef, Weak, ParseContext}`,
   `#[must_use]` `object::handle::KernelHandle`,
   `process::session::SessionRef`, `rtl::heap::KernelHeap` (RAII `PoolBox`
   metadata and 16-byte-aligned `Vec<UnsafeCell<u128>>` blocks),
   `fsrtl::acquire::{FileAcquired, ModWriteAcquired}`, `fsrtl::ContextLockGuard`,
   `fsrtl::NotifySyncGuard`, `cache::pin::MappedHandle`, `cache::mdl::{MdlChain, OwnedMdl}`,
   `executive::rundown::{Rundown, RundownRef, ArcRundownGuard, OwnedRundownGuard}`,
   `executive::resource::ResourceGuard` (requiring a `&CriticalRegionGuard`
   witness), `executive::pushlock::PushLockExclusiveGuard`,
   `alpc::port::ReadyWake` (wake-first `Drop` guard),
   `pnp::engine::{QueryStopGuard, QueryRemoveGuard, LockGuard}`,
   `rtl::hashtable::Chunk`,
   `syscall::capture::{DeferredUserOut, DeferredIosb, DeferredUserRange}`), or
   typestates (`boot::efi::{Boot, Runtime}`) over manual acquire/release pairs.
   Domain-specific scalar newtypes (`nk_memory::{Pa, Pfn, PageCount, Pte, ProtoPte}`,
   `nk_cache::{FileOffset, FileRange}`, `nk_fsrtl::mcb::{Vbn, Lbn}`) and
   zero-allocation index accessor traits (`nk_cache::bcblist::BcbList`,
   `nk_fsrtl::mcb::McbPairs`) prevent unit confusion and hot-path copying.
   - *Enforcer:* workspace-wide `clippy::let_underscore_must_use = "deny"` and
     compiler `must_use` diagnostics, `arch::set_irql`, `region-guard`,
     `pool-free`, `pool-alloc`, `frame-alloc`, `thread-current`,
     `process-current`, `kernel-map`, `handle-open`, `resource-pushlock`, and
     `ob-ref` confinement checks (with `raw_pool_alloc`, `raw_frame_alloc`,
     `raw_thread_current`, `raw_process_current`, `raw_kernel_map`,
     `raw_handle_open`, `raw_resource_pushlock`, and `raw_ob_ref_deref` all
     locked at `0`) in `tools/unsafe_audit_gate.py`, and lock/IRQL rank checks;
     `doc/LOCKING.md`.

9. **User-reachable code does not panic and does not allocate infallibly.** A
   kernel panic is a bugcheck; Ring 3 must not hold a DoS lever via unchecked
   arithmetic, slicing, `unwrap`/`expect`, or unbounded/infallible allocation
   (use `memory::pool::{PoolBox, PoolArc, PoolVec}` and `rt::try_*` fallible
   constructors on user-reachable paths).
   - *Enforcer:* workspace-root `clippy.toml` `disallowed-methods` forbidding
     infallible `Vec`/`VecDeque`/`String::with_capacity` across every crate in
     the workspace, live registry value and hive byte quotas in `lib/registry`,
     compiler totality lints (`clippy::unwrap_used`,
     `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`)
     denied on untrusted-input parsers (`lib/pe`, `lib/acpi/{dmar,ivrs,iort}.rs`,
     `lib/registry/regf.rs`, `lib/security/ci.rs`, `lib/memory/{probe,vad,reloc,image}.rs`,
     `lib/rtl/{format,scan,message,version}.rs`, `kernel/syscall/capture.rs`)
     and every subsystem syscall boundary adapter (`kernel/*/syscalls.rs`,
     enforced mechanically by `syscall-adapter-lints` in
     `tools/unsafe_audit_gate.py`),
     deterministic host corruption sweeps in `make test`, hostile Ring 3
     syscall storm in `make gate-full`, and boundary mutants in
     `tools/mutants/`; `doc/TESTING.md`.

10. **`unsafe impl` and `unsafe trait` carry a per-field argument.** Every
    `unsafe impl Send`/`Sync` justifies every field of the type; `unsafe trait`s
    owned wholly by NK are sealed or explicitly scoped.
    - *Enforcer:* `clippy::missing_safety_doc` / `undocumented_unsafe_blocks`
      and `tools/unsafe_audit_gate.py` inventory ratchet.

11. **Say why.** Every `unsafe` block carries a `// SAFETY:` comment naming the
    concrete invariant or check that makes it sound, and every `unsafe fn`
    carries a `# Safety` section. `"per the contract"` is legal only at an
    `extern` boundary edge forwarding a documented WDK/ABI precondition — never
    inside a safe function, and ratcheted down on interior `unsafe fn`s.
    - *Enforcer:* clippy (`undocumented_unsafe_blocks`, `missing_safety_doc`
      with `check-private-items`, workspace-wide
      `multiple_unsafe_ops_per_block = "deny"` in `Cargo.toml` with `#[allow]`
      confined to `kernel/selftest` and `user/*` test harnesses, and crate-root
      `#![deny(clippy::cast_possible_truncation, clippy::cast_sign_loss)]` in
      `kernel/main.rs` — allowing only `mod selftest` — and `boot/main.rs`) and
      `tools/unsafe_audit_gate.py` (`per_the_contract_safe` locked at `0`).

12. **`unsafe` lives in listed files.** Never use `static mut`. Hardware and
    MMIO access lives in `kernel/arch/`, `kernel/hal/`, and `kernel/memory/io.rs`
    through bounded `Mmio` / `IoMapping` capabilities using volatile raw
    operations; `#[cfg(target_arch)]` is confined to `kernel/arch/` and
    `kernel/selftest/`; raw `arch::set_irql` is confined to `kernel/arch/`,
    `kernel/kcore/`, and fatal bugcheck (`kernel/debug/mod.rs`). Pure `lib/` crates
    use `#![forbid(unsafe_code)]`; where a `lib/` crate requires `unsafe`
    (such as intrusive queues or the arena heap), confine it to the minimum
    required modules with `#[deny(unsafe_code)]` on the rest of the crate.
    Every zero-unsafe leaf file carries `#![deny(unsafe_code)]` or
    `#![forbid(unsafe_code)]`; every production file containing `unsafe` is
    listed in the shrinking manifest `tools/unsafe_tcb.txt`.
    - *Enforcer:* rustc `static_mut_refs` / `unsafe_code` lints and
      `tools/unsafe_audit_gate.py` (`make unsafe-check`).

Atomics follow a thirteenth rule in [`doc/LOCKING.md`](LOCKING.md#atomics-rule):
every production `Atomic*` field or static declaration carries an
`// ATOMIC(abi | lock | protocol(<Heading>) | stat):` tag, `SeqCst` sites
state their Dekker partner or full-barrier ABI contract, and
`tools/unsafe_audit_gate.py` enforces tags, zero write-only statics, and the
`atomics` / `seq_cst` ratchets.
