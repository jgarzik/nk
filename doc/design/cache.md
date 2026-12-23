# Cache manager (`cache`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`cache` implements the Windows file-system cache shared by `fastfat.sys` and
`ntfs.sys`: per-file `SharedCacheMap`s, 256 KiB system-cache views (`VACB`),
copy/MDL/async reads and writes, single-view and multi-view (`Obcb`) metadata
pins with LSN log-flush callbacks, sequential read-ahead, dirty-page
throttling, lazy write-behind, and bounded shutdown draining. Pure extent,
dirty-bitmap, BCB-list, read-ahead, and drain logic lives in `lib/cache/`;
kernel integration lives in `kernel/cache/`.

## Architecture and flows

### FS / Cc / Mm three-way flow and lock order

```text
File system (ntfs / fastfat, holds FCB Main / Paging ERESOURCE)
  --> CcCopyRead/Write · CcPinRead · CcMdlRead
  --> Cache manager (SharedCacheMap -> 256 KiB VACB / BCB / Obcb)
        --[MASTER -> DIRTY -> VACB]--> Mm system-cache views (PFN lock)
                                         --> Paging IRP (IRP_PAGING_IO)
                                               back into FS -> Disk

Lazy writer / read-ahead / shutdown drain (executive::work):
  1. AcquireForLazyWrite / AcquireForReadAhead (FS lock FIRST)
  2. FlushToLsn(lsn) if pinned metadata (NTFS $LogFile WAL)
  3. MmFlushSection (up to 16-page runs) -> Paging IRP
  4. ReleaseFromLazyWrite
```

**Lock-order invariant:** A filesystem acquires its FCB `ERESOURCE` before
calling `Cc`, and `Cc` acquires per-map `bcb_lock` and BCB resources inside
that call. Asynchronous paths (`lazy`, read-ahead, explicit flush) always
acquire the filesystem lock first via its callback before touching `bcb_lock`
or `MmFlushSection`, preventing FS <-> Cc lock inversion.

## Design decisions and invariants

- **Shared and private cache maps:** `CcInitializeCacheMap` attaches one
  `SharedCacheMap` per file (`SOP.SharedCacheMap`, backed by a
  `DataSectionObject` rounded to 1 MiB) and one `PrivateCacheMap` per caching
  `FILE_OBJECT`. Both lead with PDB-checked Windows headers (`OpenCount`,
  `FileSize` for `CcGetFileSizePointer`, `SectionSize`, `ValidDataLength`,
  `ValidDataGoal`, `ReadAheadMask`, `FileObject`) followed by NK state under
  `CcMasterLock`/`CcDirtyLock` and RAII `ScmRef` counting.
  `CcUninitializeCacheMap` detaches the private map while the shared map stays
  alive until handles close, pins drop, and dirty data drains on a worker.
- **256 KiB VACB pool, async reads, and MDL chains:** 256 slots (64 MiB total
  cache window) with LRU recycling of unreferenced views via RAII
  `MappedView`. Active views, pins, and MDL chains wrap in
  `kcore::seh::drop_on_unwind` across paging I/O so driver exceptions cannot
  leak pins or resources. `CcAsyncCopyRead` validates locked-MDL sub-offsets
  and bounds synchronously, then runs the copy and completion callback on an
  executive worker thread rather than inline on the caller's thread.
- **Single-view BCBs and multi-view `Obcb` pins:**
  - Single-view pins embed `PUBLIC_BCB` at offset 0 with an optional
    `ERESOURCE` for metadata streams; BCB lookup and dirty-run gathering scan
    without heap allocation.
  - Multi-view spans allocate an overlay `Obcb` wrapping per-view child BCBs
    mapped into one contiguous kernel VA range so every acquired child
    resource releases on unpin or rollback.
  - `CcUnpinRepinnedBcb` with write-through flushes and unpins every child
    while preserving the first failing `NTSTATUS`.
  - `CcRemapBcb` returns a resource-free read-only handle any thread can
    unpin; `CcPreparePinWrite` supports `PIN_CALLER_TRACKS_DIRTY_DATA` without
    taking BCB resources (required by NTFS LFS).
  - **LSN log flushing:** `CcSetDirtyPinnedData` tracks oldest/newest LSNs per
    BCB; flushes invoke the filesystem's `FlushToLsn` callback before issuing
    paging writes (WAL invariant) and restore both LSNs on transient write
    failure.
- **In-flight flush serialization:** Dirty runs publish on the map's
  `inflight` list before releasing `bcb_lock` so synchronous flushes and
  purges wait on overlapping lazy-writer I/O before returning.
- **Lazy writer, throttling, and shutdown drain:** The first dirty page arms
  a 3 s timer (re-arming every 1 s while dirty/closing maps exist) serviced by
  bounded critical work items (`2 + cpus/4`, max 8). `CcCanIWrite` /
  `CcDeferWrite` throttle FIFO against the dirty-page threshold.
  `shutdown_flush` drains all dirty/closing maps in round-robin 64-map batches
  so a failing volume cannot starve healthy ones, bounding retryable stalls to
  three non-progress attempts.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| VACB pool size | Fixed 256 slots (64 MiB VA window), where Windows scales with RAM. |
| `CcSetFileSizes` tail zeroing | Purges whole pages only; does not zero the partial tail of the last page when a purge is refused. |
| `CcPurgeCacheSection` I/O collision | Retries briefly and fails instead of blocking indefinitely behind non-Cc I/O. |
| Write throttling | Hard dirty-page threshold only; Windows' soft throttle and memory-availability pre-check are omitted. |
