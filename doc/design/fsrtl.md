# File system runtime library (`fsrtl`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`fsrtl` provides the shared services Windows filesystems (`fastfat`, `ntfs`,
`npfs`, `msfs`) and Filter Manager (`fltmgr`, `wimmount`) depend on: Cc/Mm
file-locking acquisition, cache fast I/O, oplocks, byte-range locks, directory
change notification, mapping control blocks (`LARGE_MCB`), tunnel caches,
ECPs, stream/file contexts, stack-overflow workers, and volume events. Pure
state machines and canonical run/filter logic live in `lib/fsrtl/`; kernel
glue lives in `kernel/fsrtl/`.

## Architecture and flows

### Cc / Mm / Filter Manager file acquisition

Whenever `Cc` or `Mm` flushes, purges, creates a section, or runs the
modified-page writer, it calls `FsRtlAcquireFile*` inside a critical region
targeting `IoGetRelatedDeviceObject(file)` (top of filter stack):

```text
Cc / Mm (Flush · Section · ModWrite)
  --> 1. Filter Manager / FS filter callback (fltmgr.sys / wimmount.sys)
           if STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY -> done (post-op on release)
  --> 2. FAST_IO_DISPATCH Acquire routine
           if handled -> done
  --> 3. Default FCB header: Main ERESOURCE -> Paging ERESOURCE
```

RAII `FileAcquired` / `ModWriteAcquired` guards own `ObRef<FILE_OBJECT>` and
wrap callbacks in `Guard::Undo` so SEH exceptions release FCB resources and
leave the critical region before unwinding.

### Cancel-safe pending IRP ownership

Directory notify, byte-range locks, and oplocks share one concurrency rule to
eliminate cancel-vs-uninitialize UAF races: pending IRP tables live in
subsystem-global spinlocks keyed by monotonic IDs, never inside caller-owned
structs.

- **Directory notify:** Pending IRPs live in `ACTIVE_NOTIFY_IRPS` keyed by
  `watch_id`; cancel and report/cleanup swap `CancelRoutine` under the same
  lock. Also implements the undocumented Win10 `ntfs.sys` lite notify pair
  (`FsRtlNotifyFilterChangeDirectoryLite` / `ReportChangeLiteEx`), refusing
  extended-record flag bit 2 with `STATUS_NOT_SUPPORTED`.
- **Byte-range locks:** Pending waiter queues live in `FILE_LOCK_SPIN` keyed
  by `LockRecord::id` with completion callbacks stored by value, so
  `cancel_lock_irp` never dereferences a concurrently freed `LockRecord` or
  `FILE_LOCK`.
- **Oplocks:** Supports Level 1, Level 2, Batch, Filter, and Win7+ `R`/`RH`/
  `RWH` oplocks with ECP oplock keys, atomic create reservations
  (`FILE_OPEN_REQUIRING_OPLOCK`), and owned holder-process `ObRef` lists for
  break-owner queries. `FILE_RESERVE_OPFILTER` at create returns
  `STATUS_OPLOCK_NOT_GRANTED`.

## Design decisions and invariants

- **Fast I/O through cache:** `FsRtlCopyRead`/`Write` and `FsRtlMdlReadDev`/
  `PrepareMdlWriteDev` enforce Windows' IRP fallback rules (non-null top-level
  IRP, write-through, `>= 16 MiB`, or `> 8 KiB` past VDL) and set
  `FSRTL_FAST_IO_TOP_LEVEL_IRP` around `Cc` calls.
- **Mapping control blocks (`LARGE_MCB`):** Maintains Windows' canonical form
  (no empty runs, no adjacent coalescable runs, no trailing hole, 32-bit
  `Vbn`/`Lbn`). Reads scan without allocation; mutators drop all guards before
  raising `STATUS_INSUFFICIENT_RESOURCES` at the export edge on OOM.
- **EOF serialization:** Coordinates extending writes against
  `ValidDataLength`, dropping and reacquiring its fast mutex cleanly across
  sleeps.
- **Tunnel caches:** Case-insensitive `(directory, name)` cache preserving
  creation times across delete/rename-then-recreate (including `ntfs.sys` `Ex`
  short-name flags), defaulting to 256 entries / 15 s (overridable via
  `Control\FileSystem\MaximumTunnel*`).
- **Contexts and ECPs:** Per-stream contexts live on
  `FSRTL_ADVANCED_FCB_HEADER` under RAII `ContextLockGuard` (remembering V1+
  `PushLock` vs V0 `FastMutex` on acquire and fast-failing `0x139` on corrupt
  links during teardown); per-file contexts auto-clean on file deletion. Typed
  ECP lists attach to `IRP_MJ_CREATE` for oplock keys and minifilters.
- **Stack-overflow workers:** Dedicated normal and paging-file worker threads
  keep deep filesystem recursion off the caller's stack.
- **Volume startup and events:** Boot creates permanent notification event
  `\Device\VolumesSafeForWriteAccess` (signaled by `smss` after `autochk`);
  `FsRtlNotifyVolumeEvent` dispatches all nine `GUID_IO_VOLUME_*` notifications
  on the volume PDO (mount async on a worker, others synchronous).

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| `FastIoCheckIfPossible` | Questionable fast I/O falls back directly to the IRP path instead of invoking the 8-argument callback. |
| `FsRtlAreNamesEqual` | Compares character-by-character without heap-allocating upper-cased copies (never raises OOM). |
| `FsRtlGetVirtualDiskNestingLevel` | Stops by name if a disk reports itself as a nested virtual disk. |
| `FsRtlTeardownPerStreamContexts` | Skips headers whose flags indicate non-advanced / no filter context support. |
