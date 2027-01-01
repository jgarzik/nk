# Memory (`memory`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`memory` owns physical frame allocation, the PFN database, the non-paged
kernel pool (NX direct-map shards plus RWX dynamic-VA executable pool),
dynamic kernel VA mappings (coalescing free-list interval allocator),
per-process user address spaces (sorted `Vec<Vad>` + `CR3`/`TTBR0`), data and
`SEC_IMAGE` sections, mapped-page writeback, working-set trimming, disk paging
files, and per-session space.
Pure address/PTE types, frame/PFN/VAD/pagefile state machines, and `SEC_IMAGE`
helpers live in `lib/memory/`; hardware paging and kernel integration live in
`kernel/memory/`.

## Architecture and flows

### Page fault resolution

Every kernel cache-view fault and every user-mode fault enters one decision
path:

```text
Page fault (VA, access, mode)
  |-- Kernel non-cache VA or IRQL >= DISPATCH -> Bugcheck (0x50 / 0xA / 0xD1)
  |-- System-cache VA (Cc view) -> Prototype PTE under PFN lock:
  |     |-- Valid / Standby   -> Map frame into view PTE
  |     |-- Collided I/O      -> Wait on in-flight read event
  |     +-- On disk           -> Clustered paging read (up to 16 pages)
  +-- User VA (< USER_PROBE_ADDRESS) -> VAD lookup under AddressSpace::lock:
        |-- No VAD / denied   -> STATUS_ACCESS_VIOLATION
        |-- PAGE_GUARD        -> Clear guard, STATUS_GUARD_PAGE_VIOLATION
        |-- Demand-zero       -> Zero fresh frame, install present PTE
        |-- Swapped PTE       -> Pin swap slot -> paging read -> install PTE
        |-- Copy-on-write     -> Copy frame to private page, mark writable
        +-- Mapped/SEC_IMAGE  -> Resolve via ControlArea prototype PTE
```

### Private page swap-out and demand fault

```text
Trimmer (memory::trim)
  1. Age PTEs (Accessed bit), select dirty private page
  2. Allocate swap slot (pf_idx, slot) -> non-cached paging write to pagefile
  3. Replace PTE with swap-slot PTE, shoot down TLB, free frame

Later user fault (memory::vm)
  1. Pin swap slot (prevents ABA slot reuse while AddressSpace::lock is dropped)
  2. Non-cached paging read into fresh frame
  3. Re-check PTE under AddressSpace::lock, install present PTE, unpin slot
```

## Design decisions and invariants

- **Physical frames and PFN database:** Physical addresses, frame numbers,
  page counts, hardware PTEs, and prototype PTEs use strong newtypes across
  `lib/memory/`, `boot/`, `kernel/arch/`, and `kernel/memory/`. Every usable
  RAM frame has a `PfnEntry` tracking state (`Free`, `Active`, `Standby`,
  `Modified`, `ModifiedNoWrite`, `InPage`) and checked reference/share counts.
  Callers outside `kernel/memory/` own frames strictly via RAII `OwnedFrame` /
  `OwnedFrames`. Collided in-page waiters signal outside `pfn::lock()`, and
  reclaimed `Standby` control areas defer-free outside the PFN lock.
  `MEM_WRITE_WATCH` VADs pre-allocate their bitmap at reservation so faults
  and trims record writes in O(1) without allocation.
- **Allocator scaling and paging reserves:** Single-frame allocations and frees
  use 16 cache-padded per-CPU magazines (`FRAME_MAGS`, capacity 32, batch
  refill/spill 16) that refill from or spill to `PFN` without nesting locks.
  `PFN` retains a 32-frame emergency `PAGING_FRAME_RESERVE` refilled first on
  frame return for paging-path I/O under memory pressure. Demand-zero 4 KiB
  zeroing (`fault.rs`, `vm.rs`) and COW 4 KiB copies (`vm.rs`, pinned via
  `FramePin::of_present` into `OwnedFrame::alloc_unzeroed`) run outside both
  `pfn::lock()` and `space.lock()`.
- **Non-paged kernel pool:** All pool allocations stay non-paged (even when
  `PagedPool` is requested). Small allocations (`< PAGE_SIZE - 64`) route to 16
  cache-padded per-CPU shards (`SHARDS`, 512 KiB arenas allocated unlocked)
  with a lock-free arena-to-shard directory (`ARENA_BASES`/`ARENA_SHARDS`) so
  cross-CPU frees lock only the owning shard. Large allocations (`>= PAGE_SIZE
  - 64`) hash by VA across 16 cache-padded `LARGE_SHARDS`, and executable RWX
  allocations shard across 4 small-arena `EXEC_SHARDS` (with lock-free
  `EXEC_ARENA_BASES`/`EXEC_ARENA_SHARDS` lookup and low-RAM sibling fallback)
  plus 4 `EXEC_LARGE_SHARDS`; physical frames, page-table mappings, and rehash
  tables are allocated, zeroed, unmapped, and freed outside pool shard locks.
  A static 16 x 1 KiB `PAGING_RESERVE`
  backs `irp::alloc_for_paging` so swap-out and modified-page writeout IRPs
  succeed even when general pool is exhausted. The arena mutates headers and
  guard bytes via raw pointers rather than holding `&mut [u8]` over live
  allocations, preventing aliasing UB with drivers. Free blocks are binned by
  size, so the cost of an allocation does not grow with the number of live
  blocks; their
  links are in the block header, never in memory a driver was given. Callers
  allocate exclusively through RAII `PoolBox`, `PoolBlock`, `PoolArc`, and
  `PoolVec`.
- **Direct-map RO+NX and W^X:** The direct physical map is non-executable
  everywhere. `nkload` splits 2 MiB direct-map blocks to mark non-writable
  kernel PE sections, `BootInfo`, UEFI memory maps, boot modules, and Secure
  Boot databases RO+NX; at runtime NK performs a two-pass update (pre-split,
  then allocation-free permission flip + batched TLB shootdown) to mark
  `ZERO_FRAME`, non-writable driver/session-image pages, and wiped boot
  entropy RO+NX, restoring RW+NX before freeing frames on unload.
- **TLB shootdowns, PCID/ASID tagging, BBM, and I-cache:** User-space
  shootdowns target only processors currently executing in (or transitioning
  through) that `AddressSpace`'s page-table root via lock-free per-CPU
  `ACTIVE_ROOTS` tracking and lock-free per-CPU shootdown mailboxes
  (`TLB_INBOX` / `TLB_REQ` in `kernel/kcore/ipi.rs`), bypassing the global
  `CALL` lock so disjoint address spaces shoot down in parallel and single-CPU
  or inactive spaces issue zero remote IPIs. Both architectures tag TLB
  entries using pure state machines in `lib/memory/tlb_id.rs`:
  - **x86-64 PCID/INVPCID:** Enables `CR4.PCIDE` when supported, keeps a
    32-slot per-CPU PCID cache (plus generation tracking on System PCID `0`)
    using `CR3.NOFLUSH` on warm switches, and pairs a 1024-bucket `SeqCst`
    `SPACE_TLB_GEN` table and global `SESSION_TLB_GEN` (bumped on non-global
    `PML4[498]` session flushes) with `ACTIVE_ROOTS` so detached spaces and
    other warm PCIDs flush on re-entry. Above 32 user pages, invalidation uses
    `INVPCID` type 1 (or current-`CR3` reload) to preserve other PCIDs and
    global entries; kernel global flushes (`CR4.PGE` toggle) stay targeted up
    to 128 pages so 64-page (256 KiB) cache-view unmaps preserve global kernel
    TLB entries.
  - **arm64 ASID:** Probes `ID_AA64MMFR0_EL1.ASIDBits` (8- or 16-bit), tags
    `TTBR0_EL1[63:48]` under `Rank::TlbAsid` (`ASID_ALLOC`) while preserving
    every active CPU's ASID across eviction and generation rollover, holds
    `ASID_ALLOC` across `TCR_EL1.EPD0` break-before-make without per-switch
    `tlbi vmalle1`, and uses `tlbi vae1is` / `tlbi aside1is` broadcasts for
    user invalidation.
  Multi-page PTE sweeps batch shootdowns in RAII `TlbBatch` guards, and
  dynamic kernel mappings travel in RAII `KernelMapping` owners. On arm64,
  live PTE changes use break-before-make (clear, `tlbi`, write), software
  aging clears the access flag, and executable installs synchronize I/D caches
  at `CTR_EL0.DminLine` stride.
- **Encapsulated sorted VAD table and mapped-view teardown:** Per-process VADs
  are stored in a sorted `Vec<Vad>` queried by binary search. Structural VAD
  edits go
  through `AddressSpaceInner` methods that maintain the `VadKind::Mapped` /
  `mapped_sections` bijection. Detaching a mapped view clears and shoots down
  PTEs under `AddressSpace::lock` and returns a `#[must_use]` `DetachedView`
  finished outside the lock; `SEC_RESERVE` commits verify VAD generation and
  section identity to prevent ABA.
- **System-cache views:** A 4 GiB kernel VA window of 256 KiB non-`Copy`
  `CacheSlot`s pre-allocates page tables mutated under the PFN lock. Unmapping
  transfers dirty bits to PFN entries, issues one SMP TLB shootdown, and moves
  unreferenced frames to `Standby` or `Modified`.
- **Virtual memory locking (`NtLockVirtualMemory`):** Faults eligible pages
  in, rejects `PAGE_NOACCESS` / `PAGE_GUARD`, verifies hardware residency
  under `AddressSpace::lock`, requires `SeLockMemoryPrivilege` for
  `MAP_SYSTEM`, and distinguishes idempotent `MAP_PROCESS` from counted
  `MAP_SYSTEM`.
- **Mapped-page writer, views, and trimming:** Section references, flush
  holds, subsection views, and paging MDLs (`PagingMdl`, keeping NK's
  authoritative PFN array outside driver-writable memory) are RAII-owned. The
  mapped-page writer flushes contiguous dirty runs (up to 16 pages) under
  SEH-covered `ModWriteAcquired`, rotating skipped frames to the tail so one
  unwriteable page never starves progress. Private, COW, and relocated-image
  user frames carry `PRIVATE_USER` owner identity (`space_root`, `va`) and an
  optional retained clean paging-file swap slot in `PfnDb`: read-only swap-in
  retains the slot so a later clean eviction skips disk writes, while any
  write discards it and freeing/unmapping releases it. COW breaks and
  relocated-image pages inside mapped views charge global commit (growing
  paging files on demand) and trim/swap out alongside private VADs via
  `swap_out_space`, which serializes per space via `swap_lock`. Background
  trimming uses RAM-proportional low/high watermarks (~3.1%/6.2% of usable
  RAM, clamped to 2-32 MiB / 4-64 MiB) and rotates across processes via a
  round-robin PID cursor.
- **`SEC_IMAGE` sections:** File-backed image sections flush any dirty
  `DataSectionObject` before parsing PE headers and `.reloc` via paging I/O,
  demand-page preferred-base prototype frames through a standalone
  `ControlArea`, map per-section protections with COW on writable sections,
  and apply base relocations on relocation. An idle `ImageControlArea` remains
  attached while its backing `ControlArea` holds `Standby` prototype frames so
  relaunching an executable soft-faults from RAM; Standby reclaim reaps it
  automatically when `pfn_refs` reaches 0, and `MmFlushImageSection` /
  `MmForceSectionClosed` purge and reap it immediately on delete/overwrite.
- **Fault-protected user copy:** Kernel reads/writes of user memory use one
  assembly fixup leaf (`memory::user::copy`); faults return an error without
  invoking SEH unwinding.
- **Lock order and commit-limit growth:** `AddressSpaceSwap` -> `AddressSpace`
  -> `Pagefiles` -> `Pfn` ([LOCKING.md](../LOCKING.md)). `PAGEFILES` is never
  held across `AddressSpace::lock` or file I/O. When a virtual commit charge
  exceeds `total_usable_frames() + pagefile::total_pages()` while paging files
  still have headroom below `max_pages`, callers (`vm.rs`, `view.rs`) drop held
  MM locks at `PASSIVE_LEVEL` (with APCs enabled and no ranked passive locks
  held), call `pagefile::grow_for_commit` (sharing `ExtendGuard` / halving /
  backoff / `EXTEND_DONE` with swap-slot growth), re-acquire locks, re-validate
  VAD/generation/section state, and retry with a bounded attempt cap.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Paged pool and driver images | Pool is always non-paged and driver images stay resident (no kernel-code paging). |
| arm64 dirty tracking | Hardware dirty-bit updates are not enabled; writable cache-view PTEs are treated as dirty on unmap. |
| `MmAllocatePagesForMdlEx` | All-or-nothing allocation, where Windows may return a partial MDL. |
| System mappings | Always non-executable regardless of caller priority flags. |
| Per-session VA space | Implemented on x86-64 via `PML4[498]`; arm64 fails closed with `STATUS_NOT_SUPPORTED`. |
