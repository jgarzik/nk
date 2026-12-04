# Unsafe code rules

These rules govern every `unsafe` block, `unsafe fn`, `unsafe trait`, and safe
abstraction in NK.

1. **Safe means sound.** A safe function or method must not be able to cause
   undefined behaviour for any arguments a safe caller can construct.
   - A safe function takes a raw pointer or integer address only as a key
     (compared, stored, looked up) or after verifying it against a table the
     kernel owns. Any function that dereferences, frees, or turns an
     unverified raw pointer into a reference (`&'a T` / `&'a mut T`) is
     `unsafe fn`.
   - Types with an `unsafe` constructor document `# Invariants`, keep their
     fields private, and preserve those invariants across every safe method
     (including `Clone`/`Copy` and factory methods).
   - Never free an allocation behind a live `&T` parameter (`dereferenceable`
     aliasing UB); take a raw pointer or an owning value (`self`) and end all
     borrows before freeing.

2. **Discharge at the edge.** Obligations are discharged once at the boundary
   and carried inward by types:
   - **System-call boundary (`kernel/svc`):** `register_services!` is the
     single entry where raw C ABI arguments become scoped, non-`Copy`
     `UserIn<'s, T>`, `UserOut<'s, T>`, `UserInOut<'s, T>`, `User*Buf<'s>`,
     `UserCounted<'s, T>`, `UserSelfDelimited<'s>`, `UserVa`, or `Unsupported`
     handles bound to a single-minted `Requestor<'s>` (`PreviousMode`). Values
     crossing the boundary implement `nk_ntabi::Pod` (`FromBytes`/`IntoBytes`:
     all bit patterns valid, no uninitialised padding). Nested pointers are
     projected from captured snapshots via typed `Field` / `Counted` tokens,
     never re-read from caller memory. Deferred writes use `DeferredUserOut<T>`.
     NK-internal code calls interior functions, never `svc::nt::*` / `svc::zw::*`.
   - **Object manager (`kernel/ob`):** Concrete types are never erased to
     `*mut u8` / `*mut c_void` once known. `ObRef<T>` is `Send + Sync` when
     `T: TypedBody`; `SafeBody: Send + Sync` gates `Deref<Target = T>`.
     NK-private object types are registered via `Kind<T>` (tying `T` to its
     destructor and refusing driver `ObCreateObject`) and constructed via
     `create_typed_with` so uninitialised bodies are never published. Handle
     lookups carry rights in `Granted<T, R>`.
   - **No `usize` shadow handles:** Hold `ObRef<T>` instead of round-tripping
     owning object pointers through `usize`.

3. **Foreign memory is foreign.** User memory, driver-visible structs
   (`DEVICE_OBJECT`, `IRP`, `FILE_OBJECT`, `KEVENT`, `ERESOURCE`, ...), driver
   buffers, firmware tables, and other processes' pages may be mutated outside
   Rust's aliasing model. Never form `&`, `&mut`, or slices over them.
   - Access is by copy (`Pod`), field-by-field through raw pointers (`&raw const`
     / `&raw mut`), or through `ob::object::Opaque<T>` (`UnsafeCell` +
     `PhantomPinned`, `Send + Sync` only for `T: ForeignAbi`) when a driver-
     visible struct is embedded inside a `SafeBody` NK struct.
   - *Current status of `Process`/`Thread`:* `Process` and `Thread` still embed
     raw `[u8; EPROCESS_SIZE]` / `[u8; ETHREAD_SIZE]` prefixes and do **not**
     implement `SafeBody` yet (deferred to Phase 2). Do not form `&Process` or
     `&Thread` from driver pointers.
   - **Rule 3a — Single-operation `Atomic*::from_ptr`:** Reading or updating a
     single shared machine word inside a driver-visible struct via
     `Atomic*::from_ptr(&raw mut (*p).field).load/store/swap/compare_exchange(...)`
     is permitted when (a) the pointer is properly aligned and live for that
     single operation, (b) the resulting `&Atomic*` never escapes the expression,
     and (c) every NK access to that word uses matching atomic operations
     (never mixing plain and atomic accesses on the same shared word).

4. **SEH unwinds skip `Drop`.** On `*-unknown-uefi` with `panic = "abort"`,
   Rust cannot use `extern "C-unwind"` without emitting `__CxxFrameHandler3`
   personality symbols; instead NK's SEH dispatcher unwinds straight through
   kernel frames without running Rust destructors (`doc/design/exceptions.md`).
   - Every driver function pointer is wrapped in `ke::seh::DriverFn` and
     invoked through `ke::seh::call`. Direct calls to driver function pointers
     are forbidden outside `kernel/ke/seh.rs`.
   - Every `#[must_use]` kernel guard increments the per-thread live-guard
     counter (or per-CPU spin-guard depth) on acquisition and decrements it on
     drop; `seh::call` with `Guard::Nothing` asserts `live_guards ==
     unwind_covered` and `spin_guard_depth == spin_guard_covered` (so every
     live guard above the driver call is covered by an enclosing `Guard::Base`,
     `Guard::Undo`, or `drop_on_unwind` frame).
   - Whenever a `Drop` value (lock guard, `ObRef`, `Vec`, stack `KEVENT`,
     `OpenPacketGuard`) must stay live across a driver call, wrap it in
     `ke::seh::drop_on_unwind` so an SEH unwind runs its real `Drop`.
   - Frame-discarding non-local transfers never abandon live Rust service
     frames: `NtCallbackReturn` records `pending_cb_return` and returns through
     Rust to the assembly boundary (`nk_syscall_entry` / `nk_trap_common`
     disposition 2); `NtTerminateProcess` / `NtTerminateThread` defer via
     `request_terminate` and exit at `syscall_dispatch` /
     `finish_user_trap_exit` (while `PsTerminateSystemThread` calls
     `thread::exit` directly at `PASSIVE_LEVEL` per the WDK contract).
     `thread::exit` bugchecks `0x139` (`KERNEL_SECURITY_CHECK_FAILURE`) if any
     live guards, spin guards, passive ranks, APC IRQL guards, or callback
     frames remain held.

5. **Paired operations are guards.** Prefer scoped guards over manual
   acquire/release pairs.
   - Every guard is `#[must_use]`, `!Send` when CPU- or thread-affine
     (`PhantomData<*mut ()>`), and borrows the protected resource where Rust
     owns it.
   - `ke::irql::Raised` enforces strict LIFO drop order on two fixed 16-entry
     stacks: per-CPU `IrqlStack<16>` for `>= DISPATCH_LEVEL` raises (which also
     checks `nk_ke::Held` depth so spin locks and IRQL raises stay properly
     nested) and per-thread `Thread::apc_irql_stack` (`IrqlStack<16>`) for
     `APC_LEVEL` raises (such as `FastMutexGuard` / `RankedGuardedMutex`, which
     may migrate CPUs). `SpinLock::Guard` enforces strict ascending rank via
     per-CPU `nk_ke::Held` (`MAX_HELD = 16`) and restores IRQL on drop;
     `InterruptsOff` saves/restores CPU interrupt flags without touching
     `IrqlStack`.
   - `arch::set_irql` is `unsafe` and confined to low-level `kernel/ke/`
     primitives (`irql.rs`, `spinlock.rs`, `kspin.rs`, `mutex.rs`, `thread.rs`,
     `wait.rs`, `apc.rs`); all other kernel code raises IRQL through
     `ke::irql::raise_to` / `irql::at`.

6. **Say why.** Every `unsafe` block carries a `// SAFETY:` comment and every
   `unsafe fn` carries a `# Safety` section (enforced by clippy). State the
   concrete invariant or check that discharges the obligation. "Per the
   contract" is appropriate only at an `unsafe fn` edge forwarding its own
   documented caller precondition.

7. **No `static mut`, volatile MMIO, safe `lib/` crates, and ratchets.**
   - Never use `static mut`; use atomics, a lock, or per-CPU state.
   - Device and firmware MMIO is accessed exclusively with volatile raw
     operations, never through Rust references.
   - Pure `lib/` crates use `#![forbid(unsafe_code)]`; where a `lib/` crate
     genuinely needs `unsafe` (`lib/ke` intrusive lists, `lib/mm` arena heap),
     confine it to the single required module and `#![deny(unsafe_code)]` the
     rest of the crate.
   - Every zero-unsafe `.rs` file in `kernel/` and `lib/` carries
     `#![deny(unsafe_code)]` (or `#![forbid(unsafe_code)]`), enforced by
     `tools/unsafe_audit_gate.py` in `make gate-fast`.
