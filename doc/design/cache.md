# Cache Manager (`cache`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`cache` implements the Windows file-system cache shared by unmodified `fastfat.sys` and `ntfs.sys`: per-file `SharedCacheMap`s, 256 KiB system-cache views (`VACB`), copy/MDL reads and writes, single-view and multi-view (`Obcb`) metadata pins with LSN log-flush callbacks, sequential read-ahead, dirty-page throttling, lazy write-behind, and bounded shutdown draining.

- **Pure logic (`lib/cache/`):** byte offset/range newtypes, page/view slicing, BCB extent, purge, and uncached sector-zero planning (`range.rs`), zero-alloc BCB lookup & dirty-run coalescing (`bcblist.rs`), dirty-page bitmaps (`mbcb`), write-behind scan budgets (`pages.rs`), read-ahead pattern detection (`readahead`), and shutdown drain retry state (`drain.rs`).
- **Kernel glue (`kernel/cache/`):** `mod.rs`, `map.rs`, `vacb.rs`, `pin.rs`, `copy.rs`, `flush.rs`, `size.rs`, `lazy.rs`, `throttle.rs`.

---

## Architecture & Flows

### FS <-> Cc <-> Mm Three-Way Data & Lock Flow

```mermaid
flowchart TD
    FS["File System Driver (ntfs.sys / fastfat.sys)<br/>Holds FCB Main / Paging ERESOURCE"] -->|"CcCopyRead/Write · CcPinRead · CcMdlRead"| CC["Cache Manager (kernel/cache)<br/>SharedCacheMap -> VACB (256 KiB) / BCB / Obcb"]
    CC -->|"Map/unmap 256 KiB slot<br/>(MASTER -> DIRTY -> VACB)"| MM_V["Mm System-Cache Views (kernel/memory/cache.rs)<br/>Prototype PTEs under PFN lock"]
    MM_V -->|"Page fault / MmFlushSection"| PAGING["Paging IRP (IRP_PAGING_IO | IRP_NOCACHE)<br/>back into FS driver -> Disk"]

    LAZY["Lazy Writer / Shutdown Drain<br/>(executive::work critical pool)"] -->|"1. AcquireForLazyWrite (FS lock FIRST)"| FS
    LAZY -->|"2. FlushToLsn(lsn) if pinned metadata"| LOG["FS Log Callback (NTFS $LogFile)"]
    LAZY -->|"3. MmFlushSection (up to 16-page runs)"| PAGING
    LAZY -->|"4. ReleaseFromLazyWrite"| FS
```

**Lock-order rule:** A filesystem acquires its own FCB `ERESOURCE` *before* calling `Cc`, and `Cc` acquires its per-map guarded mutex (`bcb_lock`) and BCB resources *inside* that call. On the asynchronous path (lazy writer, read-ahead, explicit flush), `Cc` always calls the filesystem's `AcquireForLazyWrite` / `AcquireForReadAhead` / `FsRtlAcquireFileForCcFlushEx` **first** before touching `bcb_lock` or `MmFlushSection`, preventing FS <-> Cc lock inversion.

---

## Key Design Decisions & Invariants

- **Shared & private cache maps (`kernel/cache/mod.rs`, `map.rs`):** `CcInitializeCacheMap` stages fresh `Scm`/`Pcm` allocations in `PoolBox` (freeing automatically on OOM or race loss) and attaches one `SharedCacheMap` per file (`SOP.SharedCacheMap`, backed by a `DataSectionObject` rounded to 1 MiB) and one `PrivateCacheMap` per caching `FILE_OBJECT` (holding sequential read-ahead history). Both `Scm` and `Pcm` are `#[repr(C)]` with their leading headers matching Windows 10 `_SHARED_CACHE_MAP` (`OpenCount` `+0x04`, `FileSize` `+0x08` for WDK `CcGetFileSizePointer`, `SectionSize` `+0x20`, `ValidDataLength` `+0x28`, `ValidDataGoal` `+0x30`) and `_PRIVATE_CACHE_MAP` (`ReadAheadMask` `+0x04`, `FileObject` `+0x08`, `scm` placed past the 120-byte ABI prefix), verified against `ntkrnlmp.pdb`. `Scm` fields are synchronized by `LockedCell` / `Peek*` cells tied to `CcMasterLock` and `CcDirtyLock`, and every internal map reference is carried by an RAII `ScmRef` (dropping its `refs` count under `MASTER`). `CcUninitializeCacheMap` detaches the private map; the shared map stays alive until all handles close, all pins drop, and dirty data drains (lazy close on a worker under RAII `fsrtl::acquire::FileAcquired`, aborting without deleting or releasing if the acquire fails). `CcUnmapFileOffsetFromSystemCache`, `CcSetFileSizes`, `CcFlushCache`, and `CcPurgeCacheSection` acquire a counted `ScmRef` via `acquire_map(sop)` wrapped in `kcore::seh::drop_on_unwind` so concurrent teardown or driver exceptions cannot leak references.
- **256 KiB VACB pool & MDL chains (`kernel/cache/vacb.rs`, `mdl.rs`, `size.rs`):** 256 slots (64 MiB total virtual cache window) with LRU recycling of unreferenced views. `get_va` / `get_va_wait` return a non-`Copy` RAII `MappedView` (owning one `active` reference released on `Drop`; `add_ref` and `free_va` are module-private). Copy, MDL, zero-data, map, and pin paths wrap active `MappedView`s, `PinnedBcb`s, and RAII `MdlChain`/`OwnedMdl` chains in `kcore::seh::drop_on_unwind` across paging I/O (`cache::make_resident`) so driver exceptions cannot leak view pins, locked MDLs, or `ERESOURCE` holds. Uncached `CcZeroData` stages its 64 KiB zeroing buffer in `PoolBox<[u8; CHUNK]>` using `nk_cache::range::sector_zero_plan`.
- **Single-view BCBs & multi-view `Obcb` pins (`kernel/cache/pin.rs`):**
  - Within one 256 KiB view: allocates a `#[repr(C)] Bcb` embedding `nk_ntabi::cc::PUBLIC_BCB` at offset 0 (`NodeTypeCode`, `NodeByteSize`, `MappedLength`, `MappedFileOffset`) with optional `ERESOURCE` for metadata streams initialized with `PinAccess`. Internal callers receive a typed RAII `MappedHandle` from `cache::pin::map_data` that unpins automatically on `Drop` (or converts to a driver opaque handle via `into_raw` at the `CcMapData` boundary). BCB lookup and dirty-run gathering traverse the live list without allocation via the `nk_cache::bcblist::BcbList` trait (`LiveBcbs`). Page-fault clustering disablement (`with_clustering_off`) restores `ETHREAD.DisablePageFaultClustering` via a `drop_on_unwind`-covered `ClusteringGuard`.
  - Spanning multiple 256 KiB views (`CcMapData`, `CcPinRead`, `CcPinMappedData`, `CcPreparePinWrite`): allocates an overlay `Obcb` wrapping per-view child `(Bcb, took_resource)` entries mapped into one contiguous kernel VA range so every acquired child resource is released on unpin or error rollback.
  - `CcUnpinRepinnedBcb` with write-through flushes and unpins *every* child view of an `Obcb` while preserving the **first failing NTSTATUS** in `*iosb` (never overwriting an earlier error with a later child's `STATUS_SUCCESS`).
  - `CcRemapBcb` returns a resource-free read-only handle (`Handle::Mapped`, or a lightweight child `Obcb` holding a parent reference so `va_base` stays mapped regardless of unpin order) that any thread can unpin; `CcPreparePinWrite` supports `PIN_CALLER_TRACKS_DIRTY_DATA` (`0x20`) without taking BCB resources (required by NTFS LFS).
  - **LSN log flushing:** `CcSetLogHandleForFile{,Ex}` registers the filesystem's `FlushToLsn` callback; `CcSetDirtyPinnedData` tracks oldest/newest LSNs per BCB, `flush_scm` / `CcUnpinRepinnedBcb` invokes `FlushToLsn` before issuing paging writes (Write-Ahead Logging invariant), and transient write failures restore both `oldest_lsn` and `newest_lsn` on redirty (`restore_dirty_lsns`).
- **In-flight flush serialization (`kernel/cache/flush.rs`):** Dirty runs are published on the map's `inflight` list *before* releasing `bcb_lock` so synchronous `CcFlushCache` / `CcPurgeCacheSection` waits on overlapping lazy-writer I/O (and `MmFlushSection` waits on `WRITE_IN_PROGRESS` frames) before returning. Retryable write errors re-dirty the run; fatal errors propagate without raising.
- **Lazy writer, throttling & shutdown drain (`kernel/cache/lazy.rs`, `throttle.rs`):**
  - First dirty page arms a 3 s timer (`CcFirstDelay`), re-arming every 1 s (`CcIdleDelay`) while dirty or closing maps exist; scans run on bounded critical work items (`2 + cpus/4`, max 8).
  - `CcCanIWrite` / `CcDeferWrite` throttle writers in FIFO order against the dirty-page threshold.
  - `CcWaitForCurrentLazyWriterActivity` acts as a completion barrier for the current scan batch without stalling behind new concurrent writers.
  - `cache::lazy::shutdown_flush()` drains all dirty/closing maps across as many 64-map batches as needed with round-robin rotation (so a failing volume cannot starve healthy ones), bounding retryable stalls to 3 non-progress attempts (`lib/cache::drain`).

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| VACB pool size | Fixed 256 slots (64 MiB VA window), where Windows scales dynamically with RAM. |
| `CcSetFileSizes` truncation tail zeroing | Purges whole pages only; does not zero the partial tail of the last page when a purge is refused. |
| `CcPurgeCacheSection` I/O collision | Retries briefly and fails rather than blocking indefinitely behind active non-Cc I/O. |
| Write throttling | Hard dirty-page threshold only; Windows' soft throttle and memory-availability pre-check are omitted. |

---

## Pointers

- Pure logic: `lib/cache/` (`range.rs`, `bcblist.rs`, `mbcb.rs`, `pages.rs`, `readahead.rs`, `drain.rs`, `uninit.rs`, `vacbidx.rs`)
- Kernel implementation: `kernel/cache/` (`mod.rs`, `map.rs`, `vacb.rs`, `pin.rs`, `copy.rs`, `mdl.rs`, `flush.rs`, `size.rs`, `lazy.rs`, `throttle.rs`)
