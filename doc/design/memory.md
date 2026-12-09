# Memory (`memory`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`memory` owns physical frame allocation, the PFN database, the non-paged kernel pool, kernel dynamic VA mappings, per-process user address spaces (`VAD` trees + `CR3`/`TTBR0`), data and `SEC_IMAGE` sections, mapped-page writeback, working-set trimming, and disk paging files (`C:\pagefile.sys`).

- **Pure logic (`lib/memory/`):** strong address/PTE newtypes (`addr.rs`: `Pa`, `Pfn`, `PageCount`, `Pte<A>`, `DecodedPte`, `ProtoPte`), frame bitmap, PFN entry states (`pfn.rs`: `PfnEntry`), x64 software PTE formats (`pte.rs`), VAD AVL tree (`vad.rs`), protection flags, `SEC_IMAGE` page descriptor & relocation helpers (`image.rs`, totality-checked), section truncation/purge/clustering rules (`section.rs`), user pointer range/alignment rules (`probe.rs`), and swap-slot bitmap with deferred free (`pagefile.rs`).
- **Kernel glue (`kernel/memory/`):** page tables (`map.rs`, `space.rs`), fault resolution (`fault.rs`, `vm.rs`), system-cache views (`cache.rs`), sections & `SEC_IMAGE` (`section.rs`, `view.rs`), flush/purge (`flush.rs`), trimmer & writer (`trim.rs`, `writer.rs`), paging files (`pagefile.rs`), and per-session space (`session.rs`).

---

## Architecture & Flows

### Page Fault Resolution Flow

Every kernel cache-view fault and every user-mode fault enters one unified decision path:

```mermaid
flowchart TD
    FAULT["Page Fault (VA, access, mode)"] --> KIND{"VA Region?"}
    KIND -->|"Kernel non-cache VA or IRQL >= DISPATCH"| BC["Bugcheck 0x50 / 0xA / 0xD1"]
    KIND -->|"System-cache VA (Cc view)"| CC_PTE["Read prototype PTE under PFN lock"]
    CC_PTE --> CC_RES{"Proto state?"}
    CC_RES -->|"Valid / Standby"| CC_MAP["Map frame into view PTE"]
    CC_RES -->|"Collided I/O"| CC_WAIT["Wait on in-flight read event"]
    CC_RES -->|"Subsection (on disk)"| CC_READ["Clustered paging read (up to 16 pages)<br/>Fault page -> view; neighbors -> standby"]

    KIND -->|"User VA (< USER_PROBE_ADDRESS)"| VAD{"Lookup VAD under AddressSpace::lock"}
    VAD -->|"No VAD or access denied"| AV["Raise STATUS_ACCESS_VIOLATION"]
    VAD -->|"PAGE_GUARD"| GP["Clear PAGE_GUARD, raise STATUS_GUARD_PAGE_VIOLATION"]
    VAD -->|"Private / Demand-Zero"| DZ["Zero new frame, install present PTE"]
    VAD -->|"Private / Swapped PTE"| SWAP["SlotPin::acquire -> paging read from pagefile<br/>Install present PTE -> release SlotPin"]
    VAD -->|"COW (Write to WRITECOPY)"| COW["Copy frame to private page, mark writable"]
    VAD -->|"Mapped File / SEC_IMAGE"| SEC["Resolve via ControlArea prototype PTE<br/>(same standby/collided/paging-read path)"]
```

### Private Page Swap-Out & Demand-Fault Lifecycle

```mermaid
sequenceDiagram
    participant TRIM as Working-Set Trimmer (memory::trim)
    participant AS as AddressSpace + PFN
    participant PF as PagefilePool (memory::pagefile)
    participant FS as NTFS / FAT32 (Paging I/O)
    participant FLT as User Fault (memory::vm)

    TRIM->>AS: Age PTEs (x64 Accessed bit), pick dirty private page
    TRIM->>PF: alloc_slot() -> (pf_idx, slot)
    TRIM->>FS: Non-cached paging write (IRP_PAGING_IO)
    TRIM->>AS: Replace present PTE with swap-slot PTE, TLB shootdown, free frame
    Note over AS,FLT: Later user access faults on swap-slot PTE
    FLT->>PF: pin_slot(pf_idx, slot) [prevents ABA slot reuse]
    FLT->>FS: Non-cached paging read into fresh frame
    FLT->>AS: Re-check PTE under AddressSpace::lock, install present PTE
    FLT->>PF: unpin_slot() -> frees slot if retired while in flight
```

---

## Key Design Decisions & Invariants

- **Physical frames & PFN database (`kernel/memory/pfn.rs`, `lib/memory/pfn.rs`, `lib/memory/addr.rs`):** Physical addresses, frame numbers, page counts, hardware PTEs, and prototype PTEs use strong newtypes (`Pa`, `Pfn`, `PageCount`, `Pte<A>`, `ProtoPte`) across `lib/memory`, `boot/`, `kernel/arch/`, and `kernel/memory/`. Every usable RAM page has a `PfnEntry` with private fields, read-only accessors, and typed `PfnDb` mutators (`allocate` with `const unsafe fn ProtoBacking::new`, `mark_modified`, `begin_write`, `finish_write`, `set_read_io`, `mark_in_page_error`) tracking state (`Free`, `Active`, `Standby`, `Modified`, `ModifiedNoWrite`, `InPage`) and checked reference/share counts (rejecting `share_count` overflow cleanly). All physical frame allocation and freeing outside `kernel/memory/` goes exclusively through RAII `OwnedFrame` / `OwnedFrames` handles (`alloc`, `alloc_within`, `adopt`, `into_pa`); raw `memory::{alloc_frames,alloc_frames_within,free_frames}` are `pub(in crate::memory)` and mechanically confined by `tools/unsafe_audit_gate.py` (`frame-alloc-confinement`, `raw_frame_alloc = 0`). Collided in-page waiters are signalled outside `pfn::lock()` to keep dispatcher/PFN lock order intact. Under memory pressure, the oldest `Standby` frame is reclaimed and its control area is deferred-freed outside the PFN lock. `MEM_WRITE_WATCH` VADs pre-allocate a per-VAD `WriteWatchBitmap` at reservation time so page faults and trims record writes in O(1) with zero heap allocation.
- **Non-paged kernel pool (`kernel/memory/pool.rs`, `lib/memory/heap.rs`):** All pool allocations stay non-paged (even when a driver asks for `PagedPool`). `Arena` accesses block headers and guard bytes exclusively through raw pointers (`*mut u8`) rather than holding a `&mut [u8]` over live arenas, preventing aliasing UB against live `GlobalAlloc` and driver buffers. All production kernel callers allocate and free exclusively via RAII `PoolBox<T>`, `PoolBlock`, `PoolArc<T>`, and `PoolVec<T>` (adopting detached C ABI pointers via `PoolBlock::adopt` / `PoolBox::from_raw`); raw `pool::{alloc,alloc_zeroed,alloc_with_tag,free}` calls are strictly confined to `kernel/memory/pool.rs` and `kernel/rt.rs` by `tools/unsafe_audit_gate.py` (`pool-free-confinement`, `pool-alloc-confinement`, `raw_pool_alloc = 0`). Guard bytes and bad-free checks catch corruption during development.
- **Direct-map RO+NX & W^X (`lib/memory/pt.rs`, `boot/main.rs`, `kernel/memory/map.rs`, `kernel/loader/mod.rs`, `kernel/executive/entropy.rs`):** Every direct-map entry is non-executable (`NX`/`PXN+UXN`). At boot (pre-SMP), `nkload` splits enclosing 2 MiB direct-map blocks via `pt::set_page_writable` to mark kernel non-writable sections (`.text`, `.rodata`, PE headers, `.pdata`), `BootInfo`, the UEFI memory-map snapshot, and all immutable `BootInfo::modules()` backing pages RO+NX. At runtime, `map::set_direct_writable_range` performs a two-pass update (`pt::prepare_page_writable` pre-split with zero permission changes, then allocation-free `pt::set_page_writable` + batched SMP TLB shootdown; no-op when permissions already match so restoring RW+NX on unload never allocates or splits) to mark `loader::ZERO_FRAME`, non-writable pages of loaded drivers and coalesced shared session-image runs, and wiped `BootInfo::entropy` pages RO+NX (runtime block-to-table splits on SMP arm64 hardware share `MmMapIoSpaceEx`'s `FEAT_BBM` level-2 requirement); driver unload restores RW+NX across the image's frames before dropping its RAII `OwnedFrames`. Hardware enforcement is verified on both x86-64 and arm64 by `mm.direct-ro-nx`, `ldr.module.driver`, and `{x86_64,aarch64}-neg-direct-{ro,nx}`.
- **TLB shootdowns, BBM & instruction cache (`kernel/arch/{x86_64,aarch64}/mod.rs`, `kernel/memory/{mod,space,map}.rs`):** `flush_tlb_range` switches to a full TLB invalidation above 32 pages (CR3 reload for user ranges / CR4.PGE toggle for global kernel ranges on x86-64; `tlbi vmalle1is` on arm64) so sparse multi-VAD trims never stall CPUs in per-page invalidation loops, and arm64 masks `va >> 12` to 44 bits (`[43:0]`) to keep `FEAT_TTL`/`RES0` bits zero. Multi-page PTE sweeps accumulate shootdown ranges in RAII `TlbBatch` guards (flushing automatically on `Drop`, or mid-loop before freeing physical frames in fixed-size batches); dynamic kernel VA reservations and fixed mappings use `#[must_use]` `memory::map::KernelMapping` (unmapping and releasing dynamic VA on `Drop` unless transferred via `into_raw`; raw `map::{alloc_va,alloc_va_aligned,map,unmap}` are `pub(in crate::memory)`, enforced by `kernel-map-confinement`, `raw_kernel_map = 0`). On arm64 (`arch::REQUIRES_BBM`), live PTE re-targeting and permission changes (`protect_one_page`, CoW) use break-before-make (`replace_pte_bbm`: clear, `tlbi`, write), software PTE aging clears `arch::PTE_ACCESSED_BIT` and restores AF faults on access, and `NtFlushInstructionCache` / executable page installs synchronize I/D caches using the architectural `CTR_EL0.DminLine` stride.
- **Encapsulated VAD tree & mapped-view teardown (`lib/memory/vad.rs`, `kernel/memory/{space,vm,view}.rs`):** `AddressSpaceInner.vads` is private and `VadTree` exposes no `&mut Vad` structural mutation (only named `commit_whole`, `decommit_whole`, `add_committed_pages`, `sub_committed_pages`, and `split_release` mutators). Structural edits go through `AddressSpaceInner::{insert_private, remove_private, split_private, insert_mapped, detach_mapped}` to preserve the `VadKind::Mapped` / `mapped_sections` bijection. `detach_mapped` clears and shoots down leaf PTEs under `AddressSpace::lock` and returns a `#[must_use]` `DetachedView` whose `Drop` bugchecks with `MEMORY_MANAGEMENT` if `finish()` is not called after releasing the lock. `SEC_RESERVE` `MEM_COMMIT` retains its `ObRef<Section>` in a slot declared before `space.lock()` (so LIFO drop releases the lock before the ref) and re-checks both `Vad::generation` and `ObRef::ptr_eq` (`has_same_section`) to prevent ABA. `AddressSpace::map_page` is `unsafe fn` with an explicit physical-frame ownership contract.
- **System-cache views (`kernel/memory/cache.rs`, `kernel/cache/vacb.rs`):** A 4 GiB kernel VA window of 256 KiB non-`Copy` `CacheSlot`s (private `va`, `&mut CacheSlot` on `map_cache_view`/`unmap_cache_view`; `Vacb` physically moves its `Option<CacheSlot>` out while `!ready` outside `VACBS.lock()`) whose page tables are pre-allocated and mutated under the PFN lock (never via `memory::map`). Unmapping transfers dirty bits into PFN entries, issues one SMP TLB shootdown, and moves unreferenced frames to `Standby`/`Modified`.
- **Swap-slot ABA safety (`lib/memory/pagefile.rs`, `kernel/memory/vm.rs`):** Page-in drops `AddressSpace::lock` across disk I/O. Holding an RAII `SlotPin` (`pin_slot`/`unpin_slot`) defers slot recycling if another thread concurrently unmaps or frees the VA while the read is in flight, preventing stale disk data from being read from a recycled slot.
- **Virtual memory locking (`NtLockVirtualMemory`):** Faults in eligible non-present committed pages, rejects `PAGE_NOACCESS` (`STATUS_ACCESS_VIOLATION`) and `PAGE_GUARD` (`STATUS_GUARD_PAGE_VIOLATION`), verifies hardware residency under `AddressSpace::lock`, requires `SeLockMemoryPrivilege` for `MAP_SYSTEM`, and distinguishes idempotent `MAP_PROCESS` from counted `MAP_SYSTEM` (`PageLockState`).
- **Mapped-page writer, views & trimming (`kernel/memory/writer.rs`, `section.rs`, `view.rs`, `flush.rs`, `fault.rs`, `trim.rs`, `pagefile.rs`):** Section-layer lifetimes are enforced by RAII handles: `Sop` (validated non-null `SECTION_OBJECT_POINTERS`), `CaRef`/`IcaRef` (owning `section_refs` and `ObRef<FILE_OBJECT>`), `FlushHold` (owning `ControlArea::flushes`), `SubsectionHold` (owning `Subsection::views`), `SubDir`/`SpareSubsection`, `PagingMdl<const N: usize>` (shared across `fault.rs`, `flush.rs`, `writer.rs`, `pagefile.rs`, and `view.rs`: pairs the ABI `MDL + [u64; N]` header with NK's authoritative `owned_pfns` copy outside driver-writable memory and unmaps any dynamic `MappedSystemVa` on `Drop`), `InPageOwned`, `WriteMdl`, and `FlushWaiters`. The mapped-page writer flushes dirty `Modified` frames in contiguous runs (up to 16 pages, selected by `lib/memory/section.rs::select_write_cluster`) through RAII `fsrtl::acquire::ModWriteAcquired` (guarded by `kcore::seh::drop_on_unwind` across filesystem calls), rotating unwriteable (`NoModifiedWriting`/no-file) or busy head frames to the tail (`rotate_modified`) so one skipped page never starves the writer. `NtCreateSection` acquires section synchronization via RAII `fsrtl::acquire::FileAcquired`. `map_view_in_space` increments `ControlArea`/`ImageControlArea` view counts before publishing the VAD so `MmPurgeSection` never observes a live user view with `user_refs == 0`; `NtFlushVirtualMemory` pins the section object across `flush_section` and chunks lengths `> 16 MiB`; `trim::swap_out_space` serializes multi-phase swap-outs per `AddressSpace` (`swap_lock`) while demoting mapped-file PTEs and swapping dirty private pages and unmapped pagefile-section frames to `C:\pagefile.sys`.
- **`SEC_IMAGE` sections (`kernel/memory/view.rs`):** Separate `ImageSectionObject` control area per PE file; file-backed `SEC_IMAGE` sections parse only PE headers + `.reloc` via paging I/O (`ImageSource::File`) and page preferred-base prototype frames on demand through `ImageBacking`'s standalone `ControlArea` subsections outside `pfn::lock()` (avoiding buffering entire binaries in non-paged kernel pool), mapping per-section protections with COW on writable sections and applying base relocations (including cross-page `DIR64`) when relocated away from preferred `ImageBase`.
- **Fault-protected user copy (`kernel/memory/user.rs`):** All kernel reads/writes of user memory go through one assembly fixup routine (`memory::user::copy`); faults return an error without invoking SEH unwinding.
- **Locking order:** `AddressSpaceSwap` -> `AddressSpace` (passive push lock) -> `Pagefiles` -> `PFN` (`Rank::Pfn`). `memory::pagefile::PAGEFILES` is never held across `AddressSpace::lock` or file I/O ([LOCKING.md](../LOCKING.md)).

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Paged pool & driver images | Pool is always non-paged and driver images stay resident (no kernel-code paging). |
| arm64 dirty tracking | Hardware dirty-bit updates are not enabled on arm64; any writable cache-view PTE is treated as dirty on unmap. |
| `MmAllocatePagesForMdlEx` | All-or-nothing allocation, where Windows may return a partial MDL. |
| System mappings | Always non-executable regardless of caller priority flags. |
| Per-session VA space | Implemented on x86-64 via per-session `PML4[498]` (`0xFFFF_F900_0000_0000..`); arm64 fails closed with `STATUS_NOT_SUPPORTED`. |

---

## Pointers

- Pure logic & layouts: `lib/memory/` (`addr.rs`, `frames.rs`, `pfn.rs`, `pte.rs`, `vad.rs`, `image.rs`, `section.rs`, `pagefile.rs`, `probe.rs`, `protect.rs`)
- Kernel implementation: `kernel/memory/` (`pfn.rs`, `pool.rs`, `map.rs`, `space.rs`, `section.rs`, `view.rs`, `cache.rs`, `fault.rs`, `flush.rs`, `vm.rs`, `trim.rs`, `writer.rs`, `pagefile.rs`, `session.rs`, `user.rs`, `stack.rs`)
