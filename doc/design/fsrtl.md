# File System Runtime Library (`fsrtl`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`fsrtl` provides the shared kernel services that Windows filesystems (`fastfat.sys`, `ntfs.sys`, `npfs.sys`, `msfs.sys`) and Filter Manager (`fltmgr.sys`, `wimmount.sys`) depend on: Cc/Mm file-locking acquisition, fast I/O over the cache, opportunistic locks (oplocks), byte-range locks, directory change notification, mapping control blocks (`LARGE_MCB`), tunnel caches, Extra Create Parameters (ECPs), per-stream/per-file-object contexts, stack-overflow worker threads, and volume notifications.

- **Pure logic (`lib/fsrtl/`):** fast-I/O & EOF eligibility/clamping rules (`fastio.rs`), FAT DBCS path validation (`name.rs`), byte-range lock table (`lock.rs`), oplock state machine (`oplock.rs`), directory notify path/filter/buffer rules (`notify.rs`), `LARGE_MCB` canonical run map with `Vbn`/`Lbn` newtypes and zero-alloc `McbPairs` trait (`mcb.rs`), tunnel cache pruning (`tunnel.rs`), exception/device-gone status lists (`status.rs`).
- **Kernel glue (`kernel/fsrtl/`):** `acquire.rs`, `fastio.rs`, `oplock.rs`, `lock.rs`, `notify.rs`, `mcb.rs`, `tunnel.rs`, `ecp.rs`, `context.rs`, `eof.rs`, `overflow.rs`, `volume.rs`, `device.rs`, `name.rs`.

---

## Architecture & Flows

### Cc / Mm / Filter-Manager File Acquisition Protocol (`kernel/fsrtl/acquire.rs`)

Whenever `Cc` or `Mm` needs to flush, purge, create a section, or run the modified-page writer, it calls `FsRtlAcquireFile*` inside a critical region so filter callbacks and filesystem lock hierarchy stay intact:

```mermaid
flowchart LR
    CALL["Cc / Mm<br/>(Flush · Section · ModWrite)"] --> FLT{"Filter Manager /<br/>FS Filter Callback?"}
    FLT -->|"STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY"| DONE["Acquired (post-op on release)"]
    FLT -->|"None / pass through"| FIO{"FAST_IO_DISPATCH<br/>Acquire routine?"}
    FIO -->|"Handled"| DONE
    FIO -->|"None / INVALID_DEVICE_REQUEST"| DEF["Default FCB Header:<br/>Main ERESOURCE -> Paging ERESOURCE"]
    DEF --> DONE
```

`FsRtlRegisterFltMgrCalls` plugs `fltmgr.sys` (and minifilters like `wimmount.sys`) into this path so filters intercept create, section sync, flush, and modified-write operations cleanly. Acquire/release dispatch targets `IoGetRelatedDeviceObject(file)` (the top of the attached filter stack), uses PDB-verified `nk_ntabi::io::fast_io_offset` dispatch indices, exposes RAII `FileAcquired` and `ModWriteAcquired` guards holding owned `ObRef<FILE_OBJECT>` references, and wraps driver callbacks in `Guard::Undo` (`AcquireUndo`) so an SEH exception inside a pre/fast/post callback always releases kernel-acquired FCB resources and leaves the critical region before unwinding.

### Cancel-Safe Pending IRP Ownership (Oplocks, Byte-Range Locks & Directory Notify)

All three async FsRtl subsystems share one strict concurrency pattern to prevent cancel-vs-cleanup UAF races:
- **Directory Notify (`kernel/fsrtl/notify.rs`):** Per-watch pending IRP queues live inside `ACTIVE_NOTIFY_IRPS` (`armed` + `queues` keyed by monotonic `watch_id`), *never* inside the watch object. `REAL_NOTIFY_SYNC` recursive locking uses RAII `NotifySyncGuard` (embedded in `NotifyReportGuard` across driver callbacks). `cancel_notify_irp` atomically unlinks the IRP from both `armed` and `queues[watch_id]` under `ACTIVE_NOTIFY_IRPS` before `IofCompleteRequest`; report/cleanup swap `CancelRoutine` under the same lock.
- **Lite directory notify (`FsRtlNotifyFilterChangeDirectoryLite`, `FsRtlNotifyFilterReportChangeLiteEx`):** undocumented routines that Win10 `ntfs.sys` uses, with one notify list per directory. Their argument order is taken from the pinned kernel. `NotifySync` is the address of the file system's `PNOTIFY_SYNC`, which is made on first use and published with a compare-and-swap. Watch flags: bit 0 watches the subtree, bit 1 ignores the buffer, bit 2 asks for extended records, which NK refuses with `STATUS_NOT_SUPPORTED`. A record names the target and `:stream`. A change below a child reaches only subtree watches, and only after the traverse callback agrees. A call with no IRP marks the directory's watches deleted. Their pending IRPs, and any later ones, complete with `STATUS_DELETE_PENDING`.
- **Byte-Range Locks (`kernel/fsrtl/lock.rs`):** Pending waiter queues live inside `FILE_LOCK_SPIN` (`waiting_by_id` keyed by monotonic `LockRecord::id` + `armed_irps` storing `complete_cb` and `context` by value). Even if `FsRtlUninitializeFileLock` frees `LockRecord` while `cancel_lock_irp` is racing in, the cancel routine never dereferences `LockRecord` or `FILE_LOCK` and unconditionally completes the IRP with `STATUS_CANCELLED`.
- **Oplocks (`kernel/fsrtl/oplock.rs`):** Supports Level 1, Level 2, Batch, Filter, and Win7+ `R`/`RH`/`RWH` oplocks with parent/target ECP oplock keys (`lib/fsrtl/oplock.rs`). `OplockObject` retains owned `Vec<ObRef<Process>>` references on active/breaking holder processes (`holder_procs`, pruned under `OPLOCK_LOCK` and dropped outside it) so `FsRtlOplockGetAnyBreakOwnerProcess` safely clones a reference under `OPLOCK_LOCK`; `cancel_oplock_irp` unconditionally completes cancelled IRPs even if `FsRtlUninitializeOplock` concurrently removed the object. `FsRtlOplockFsctrl{,Ex}` also takes the file system's `IRP_MJ_CREATE` IRP, and only answers, never completing it, since the IRP belongs to the file system. A create with `FILE_OPEN_REQUIRING_OPLOCK` takes an atomic reservation (`OplockKind::Atomic`) if its open breaks no one's oplock, else `STATUS_CANNOT_BREAK_OPLOCK`. The reservation caches nothing; the file object's `FSCTL_REQUEST_OPLOCK` turns it into the oplock asked for, and cleanup or `OPLOCK_FLAG_BACK_OUT_ATOMIC_OPLOCK` (a failed create) gives it back. NK grants no filter oplock at create (`FILE_RESERVE_OPFILTER`): it answers `STATUS_OPLOCK_NOT_GRANTED`, as Windows does when the open does not qualify.

---

## Key Design Decisions & Invariants

- **Fast I/O through cache (`kernel/fsrtl/fastio.rs`):** Implements `FsRtlCopyRead`/`Write` and `FsRtlMdlReadDev`/`PrepareMdlWriteDev` with Windows' exact guardrails (fallback to IRP on non-null top-level IRP, write-through, `>= 16 MiB`, or `> 8 KiB` past VDL; sets `FSRTL_FAST_IO_TOP_LEVEL_IRP` around `Cc` calls).
- **Mapping Control Blocks (`kernel/fsrtl/mcb.rs`, `lib/fsrtl/mcb.rs`):** Maintains Windows' single canonical form (no empty runs, no adjacent coalescable runs, no trailing hole, 32-bit `Vbn`/`Lbn` truncation). Read paths traverse the pool pair array without allocation via `McbPairs` (`RawMcbPairs`); mutators acquire `GuardedMutexGuard` and stage allocations in `RawPoolBlock`, returning `Result` so all guards and allocations drop before `or_raise` raises `STATUS_INSUFFICIENT_RESOURCES` at the `nk_with_caller_context` export edge.
- **EOF serialization (`kernel/fsrtl/eof.rs`):** Coordinates extending writes against `ValidDataLength` (`lib/fsrtl/fastio.rs::eof_needs_lock`), dropping and reacquiring its `FastMutexGuard` cleanly around waiter sleeps.
- **Tunnel caches (`kernel/fsrtl/tunnel.rs`):** Case-insensitive `(directory, name)` cache preserving creation times across delete/rename-then-recreate (`ntfs.sys` uses the `Ex` routines, whose flags key an entry by its short name and ask for a case-matching name, as the pinned kernel reads them); defaults to 256 entries / 15 s (overridable by `Control\FileSystem\MaximumTunnel*` registry keys at boot).
- **Contexts & ECPs (`context.rs`, `ecp.rs`):** Per-stream contexts live on `FSRTL_ADVANCED_FCB_HEADER` guarded by RAII `ContextLockGuard` (recording V1+ `PushLock` vs V0 `FastMutex` on acquisition so drop always releases the exact lock acquired; torn down one-by-one outside the lock in `FsRtlTeardownPerStreamContexts`, fast-failing `0x139` on corrupt links); per-file-object contexts live in `NkFileExt.contexts` and auto-clean on file deletion. Typed ECP lists attach to `IRP_MJ_CREATE` for oplock keys and minifilters. All executive pool frees in `kernel/fsrtl/` route through checked `free_pool` (bugchecking on corruption/double-free).
- **Stack-overflow workers (`kernel/fsrtl/overflow.rs`):** Dedicated normal and paging-file worker threads prevent deep filesystem/storage recursion from overflowing a thread's kernel stack.
- **Volume start-up programs (`kernel/fsrtl/device.rs`):** As Windows' `FsRtlInitializeSmssEvent` does, FsRtl makes `\Device\VolumesSafeForWriteAccess` at boot: permanent, a notification event, not signalled, with the kernel's default security. smss signals it once `autochk` and the other start-up programs have run on the volumes. `FsRtlAreVolumeStartupApplicationsComplete` answers whether that has happened. Windows learns it from a work item that waits on the event; NK reads the event's state when asked, and once it has seen it signalled the answer stays true, as Windows' flag does.
- **Volume events (`kernel/fsrtl/volume.rs`):** Dispatches all 9 `GUID_IO_VOLUME_*` target-device notifications (mount on a worker; dismount/lock/unlock/failures/chkdsk synchronously) on the volume's PDO; unknown event codes return `STATUS_INVALID_PARAMETER`.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| `FastIoCheckIfPossible` | Questionable fast I/O falls back directly to the IRP path instead of invoking the 8-argument `FastIoCheckIfPossible` callback. |
| `FsRtlAreNamesEqual` | Compares character-by-character without heap-allocating upper-cased copies (never raises OOM). |
| `FsRtlGetVirtualDiskNestingLevel` | Queries the disk normally; stops by name if a disk reports itself as a nested virtual disk. |
| `FsRtlTeardownPerStreamContexts` | Skips headers whose flags indicate non-advanced / no filter context support (Windows reads unconditionally). |

---

## Pointers

- Pure logic: `lib/fsrtl/` (`fastio.rs`, `name.rs`, `lock.rs`, `oplock.rs`, `notify.rs`, `mcb.rs`, `tunnel.rs`, `status.rs`)
- Kernel implementation: `kernel/fsrtl/` (`acquire.rs`, `fastio.rs`, `oplock.rs`, `lock.rs`, `notify.rs`, `mcb.rs`, `tunnel.rs`, `ecp.rs`, `context.rs`, `eof.rs`, `overflow.rs`, `volume.rs`, `device.rs`, `name.rs`)
