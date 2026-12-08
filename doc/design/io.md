# I/O Manager (`io`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`io` mediates every request between user mode / kernel callers and loaded driver stacks: device objects and attachment stacks, VPB volume mounting, file objects and handle access checks, IRP allocation/dispatch/cancellation/completion, fast I/O, I/O completion ports (IOCP), MDL direct and scatter/gather I/O, cancel-safe queues (`IoCsq*`), `StartIo`, and the built-in RAW filesystem.

- **Pure logic (`lib/io/`):** device-name & share-access rules (`share.rs`), mount state (`mount.rs`), dynamic buffered-I/O bounce budget (`budget.rs`), master-IRP status folding (`nk_ntabi::io`).
- **Kernel glue (`kernel/io/`):** `device.rs`, `file/` (`mod.rs`, `info.rs`, `parse.rs`, `request.rs`), `zwfile.rs`, `irp.rs`, `irpext.rs`, `irpinfo.rs`, `mdl.rs`, `mount.rs`, `fs.rs`, `raw.rs`, `completion.rs`, `csq.rs`, `startio.rs`, `build.rs`, `paging.rs`, `secure.rs`, `shutdown.rs`, `service.rs`.

---

## Architecture & Flows

### End-to-End IRP Lifecycle (Sync, Async, APC, IOCP & Cancel)

```mermaid
flowchart TD
    CALL["Caller (NtRead/Write/DeviceIoControl/Create<br/>or Zw* / IoCallDriver)"] --> FAST{"FastIoDeviceControl<br/>eligible?"}
    FAST -->|"Yes & handled"| DONE_F["Write IOSB, post IOCP if needed -> return"]
    FAST -->|"No / IRP path"| BUILD["Allocate IRP + buffer setup<br/>(DO_BUFFERED_IO / DO_DIRECT_IO MDL / NEITHER)"]
    BUILD --> DISP["IofCallDriver(top_of_stack, irp)<br/>inside Critical Region (Guard::Undo)"]
    DISP --> PEND{"Driver returned<br/>STATUS_PENDING?"}
    PEND -->|"No (completed inline)"| COMP
    PEND -->|"Yes"| WAIT{"Async handle?"}
    WAIT -->|"Sync (FO_SYNCHRONOUS_IO)"| SYNC_W["Wait on event (if UserMode interrupted:<br/>cancel IRP -> uninterruptible wait)"]
    WAIT -->|"Async"| RET_P["Return STATUS_PENDING<br/>(tracked in Thread::irp_list for NtCancelIoFile)"]
    DISP -.->|"Concurrent cancel"| CAN["IoCancelIrp -> SeqCst swap CancelRoutine<br/>-> driver cancel routine under CANCEL_LOCK"]
    CAN --> COMP["IofCompleteRequest:<br/>Unwind stack completion routines"]
    COMP --> APC["IopCompleteRequest (Special Kernel APC)<br/>in issuing thread's address space:<br/>copy buffered output, unlock/free MDL,<br/>write UserIosb, post IOCP or queue User/Kernel APC,<br/>signal Event, deref File/Event/Thread, free IRP"]
```

### Open & Volume Mount Flow (`IopParseDevice`)

```mermaid
sequenceDiagram
    participant OB as object::open_by_name
    participant IO as io::file (parse_device)
    participant MNT as io::mount (VPB_LOCK)
    participant FS as io::fs (ntfs / fastfat / fs_rec / raw)

    OB->>IO: Resolve path -> DEVICE_OBJECT + remaining filename
    alt Non-direct open on VPB device
        IO->>MNT: mounted(real_dev)
        alt VPB not mounted
            MNT->>FS: Offer IRP_MN_MOUNT_VOLUME down registered FS queue
            Note over FS: fs_rec returns STATUS_FS_DRIVER_REQUIRED -> IRP_MN_LOAD_FILE_SYSTEM -> ZwLoadDriver
            FS->>MNT: mounted_by() sets VPB_MOUNTED, links volume device, increments MOUNT_COUNT
        end
    end
    IO->>FS: IRP_MJ_CREATE (disposition, share, EA buffer, ACCESS_STATE)
    FS-->>IO: STATUS_SUCCESS -> mark FO_HANDLE_CREATED -> open handle
```

---

## Key Design Decisions & Invariants

- **Role-typed I/O views & IRP typestate (`kernel/io/irp.rs`, `device.rs`):** Driver-visible `IRP`, `IO_STACK_LOCATION`, `DEVICE_OBJECT`, and `DEVOBJ_EXTENSION` fields are accessed across `kernel/io/` exclusively through non-`Copy` role-typed views (`DrvIrp<'a>`, `CompletingIrp`, `StackLoc<'a>`, `DevPtr<'a>`, `DevExtPtr<'a>`) with bounds-checked stack-location indexing, atomic `Cancel`/`CancelRoutine`/`Flags` operations, and consuming `CompletingIrp::{free, leave_for_requestor}` final-completion ownership. Raw dereferences of unambiguous IRP/stack-location/device fields outside `irp.rs` and `device.rs` are rejected by `tools/unsafe_audit_gate.py` (`io_raw_deref_allowlist = []`). Unsent NK-allocated IRPs are owned by `FreshIrp` (`Drop` automatically discards charged `SystemBuffer`, attached `IoLockedMdl`/MDL chain, and IRP) and transition via `send_sync` / `send_sync_completion` into `SyncWait` backed by `PoolBox<Opaque<SyncState>>` (zero stack-pinned `KEVENT`s across all synchronous IRP senders, plus pool-backed `CreateContext` in `file/parse.rs` and `PoolBox<Opaque<KEVENT>>` in `build::synchronous_call`). Internal `kernel/io/` callers route through typed interior entry points (`irp::call_driver`, `FreshIrp`, `device::attached_device_ref`, `build::synchronous_call`) so driver-facing `IofCallDriver`/`IoBuild*`/`IoGetAttachedDeviceReference`/`IoFreeIrp`/`IoSynchronousCallDriver` exports are thin shims.
- **Device stacks, drivers & safe deletion (`kernel/io/device.rs`, `driver.rs`, `fs.rs`, `shutdown.rs`, `wmi.rs`):** Device refcounts, `AttachedDevice`/`AttachedTo`, `StackSize`, and `DeletePending` change under `io::device::DATABASE`. `IoCreateDevice` pre-allocates its `VPB` and default security descriptor (held in RAII `PoolBlock`s) before publishing the `DEVICE_OBJECT` so OOM never leaves a half-initialized device. Deleting a device that still has an upper filter notifies `FastIoDetachDevice` and defers freeing until detach; deleting a device while *it* is still attached to a lower device bugchecks immediately (matching Windows). Driver registry records (`driver::Record`, `ExtendedService`), reinitialization queues (`driver::REINITIALIZE`), FS-change notifications (`fs::FsNotification`), shutdown queues (`shutdown::QUEUES`), `CompletionEx` wrappers (`PoolBox<CompletionEx>`), and `SyncFileLock` own `ObRef` handles rather than manual refcount pairs, `driver::unload` uses an RAII `UnloadClaim` guard that clears the `unloading` flag on early exit, and transient WMI/driver-name/VPB/SFIO allocations use RAII `PoolBlock` owners.
- **Volume mounting & RAW (`kernel/io/mount.rs`, `fs.rs`, `raw.rs`):** `io::mount::VPB_LOCK` (`IoAcquireVpbSpinLock`) guards `VPB.Flags` (including `VPB_LOCKED` via `mount::set_vpb_locked`), `DeviceObject`, and `ReferenceCount`. Mount, verify, and `IRP_MN_LOAD_FILE_SYSTEM` requests traverse attached filters via `IoGetAttachedDeviceReference` with `IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO`; `IoVerifyVolume` swaps in a fresh unmounted `VPB` under `VPB_LOCK` on `STATUS_WRONG_VOLUME`. Recognizers (`fs_rec.sys`) trigger demand loading via `STATUS_FS_DRIVER_REQUIRED` -> `IRP_MN_LOAD_FILE_SYSTEM` -> `ZwLoadDriver`. Built-in RAW (`\Device\RawDisk`, `\Device\RawCdRom`, `\Device\RawTape`) sits last on each queue and enforces share access (`Vcb::state`), information queries, and volume lock/dismount FSCTLs. `io::mount::mount_count()` monotonically counts non-RAW mounts so remount proofs can confirm fresh mounts.
- **Buffer transport, EA/quota validation & bounce budgets (`kernel/io/file/`, `zwfile.rs`, `mdl.rs`, `irp.rs`):**
  - `DO_BUFFERED_IO` / `METHOD_BUFFERED`: unified in `kernel/io/file/request.rs`; allocates a kernel `SystemBuffer` charged against a RAM-scaled bounce budget (`lib/io/budget.rs`), copying out at most `requestor_room` bytes. `file::discard` only frees `SystemBuffer` when `IRP_DEALLOCATE_BUFFER` is set.
  - `DO_DIRECT_IO` / `METHOD_*_DIRECT`: builds an `IoLockedMdl` (`kernel/io/mdl.rs`) that pins pages (holding RAII `memory::pfn::FramePin` / cache-prototype pin records in NK-private `PoolVec<LockedPage>`) and attaches it to `Private.owned_mdl` via `irp::attach_locked_mdl` (zero bounce copy). On discard or final completion, `mdl::release_chain(&DrvIrp)` unmaps any system VA using NK's recorded page count and drops every PFN pin from NK-private storage without trusting driver-writable `MDL.Process`, `MDL.ByteCount`, or PFN entries (even if a driver detached or replaced `IRP.MdlAddress`). Driver-allocated MDLs (`MmProbeAndLockPages` / `MmUnlockPages`) keep the documented D-boundary fail-stop path.
  - **Shared EA & quota validation:** `IoCheckEaBufferValidity` / `NtCreateFile` / `NtSetEaFile` share `file::validate_ea_buffer`, and `IoCheckQuotaBufferValidity` / `NtSetQuotaInformationFile` share `file::validate_quota_buffer` over `lib/io/{ea,quota}.rs`.
  - **Synchronous file serialization (`kernel/io/file/`, `zwfile.rs`):** Synchronous `NtReadFile`/`NtWriteFile` serialize via `FILE_OBJECT.Lock` (`SyncFileLock`) using a `SeqCst` Dekker double-check between `Busy` and `Waiters` to prevent lost wakeups.
  - **Scatter/Gather (`NtReadFileScatter`, `NtWriteFileGather`):** validates handle access even when `length == 0`, probes the full `segment_array` range and checks `offset + length` overflow up front, builds **one single IRP** backed by one scatter/gather `IoLockedMdl` (`IoLockedMdl::probe_and_lock_scatter`, mapping a contiguous `SystemBuffer` via `map_system_cached` if `DO_BUFFERED_IO`), and routes through `irp::set_async_completion` so `event`, `apc_routine`/`apc_context`, IOCP, and sync/async semantics match `NtReadFile`/`NtWriteFile`.
- **IRP cancellation, reuse & remove-lock fences (`kernel/io/irp.rs`, `remlock.rs`):** Both `IoCancelIrp` and completing drivers swap `IRP.CancelRoutine` with `SeqCst` ordering paired with `IRP.Cancel`, ensuring exactly one side completes the IRP; `IoCancelIrp` bounds-checks `CurrentLocation <= StackCount` before inspecting `CurrentStackLocation`. `IoInitializeIrp` restores `live_refs = 1` after zeroing `Private` so `IoReuseIrp` preserves refcount invariants. Per-thread intrusive `Thread::irp_list` (`Rank::ThreadIrps`) tracks live async IRPs for `NtCancelIoFile`/`NtCancelIoFileEx` and thread-exit cancellation using a `live_refs` pin so concurrent completion cannot free an IRP mid-cancel. `IO_REMOVE_LOCK` uses `SeqCst` ordering between `IoCount` and `Removed` to prevent acquire/remove reordering on arm64 and x86-64.
- **Async completion & IOCP (`kernel/io/irp.rs`, `completion.rs`):** `IopCompleteRequest` runs as a special kernel APC in the issuing thread's address space, writing `UserIosb`, posting to `FILE_OBJECT.CompletionContext` (unless suppressed by event bit 0 or `FO_SKIP_COMPLETION_PORT`) or queueing a kernel/user completion APC (supporting `condrv`/`kbdclass` `rimInputApc` and Win32 overlapped I/O), and signalling the event last. Threadless or exited-thread IRPs completing at `>= DISPATCH_LEVEL` defer Stage 2 completion to a `PASSIVE_LEVEL` work item (never copying user buffers or touching passive handles at `DISPATCH_LEVEL`) and suppress user-pointer copy-out when `Tail.Overlay.Thread` is null.
- **File cleanup vs. close, `STATUS_REPARSE` & `deletes_at_passive`:** `IopParseDevice` (`parse_device`) runs inside `object::open_by_name` with a bounded 32-step `STATUS_REPARSE` redirection loop that tears down reparsed `FILE_OBJECT`s without issuing `IRP_MJ_CLEANUP` or `IRP_MJ_CLOSE`. Closing the last handle triggers `IRP_MJ_CLEANUP` (`handle_closed`); dropping the last pointer reference triggers `IRP_MJ_CLOSE` (`deleted`), deferred to a `PASSIVE_LEVEL` worker via `FILE_TYPE` `deletes_at_passive()` whenever the last ref drops above `PASSIVE_LEVEL` ([objects.md](objects.md)).
- **Fast I/O, CSQ, `StartIo`, Secure devices & Shutdown:**
  - `try_fast_device_control` dispatches `FAST_IO_DEVICE_CONTROL` (slot 9) inside a `kcore::seh::call` boundary with user probing, `SyncFileLock` serialization, and IOCP posting (`condrv.sys`, `afd.sys`).
  - `IoCsq*` (`csq.rs`), `StartIo` (`startio.rs`, including deferred start), `IoCreateDeviceSecure` (`secure.rs`, SDDL), `IoSetActivityIdIrp` / `IOP_IRP_EXTENSION` (`irpext.rs`), `IoWriteErrorLogEntry` (`errlog.rs` -> `NK-ERRORLOG` console line), and `io::shutdown` (normal queue -> base filesystems -> `cache::lazy::shutdown_flush()` -> last-chance queue).

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Synchronous `CurrentByteOffset` | NK does not auto-advance `FILE_OBJECT.CurrentByteOffset` on internal kernel helpers; explicit offsets or driver-maintained offsets are used. |
| `IoCreateDeviceSecure` class overrides | Stops the system if `Control\Class\{guid}\Properties` has per-class overrides (unused by current drivers). |
| `IoCreateArcName` | Returns `STATUS_NOT_SUPPORTED` (UEFI provides no ARC disk table). |
| IRP attribution / crypto extensions | Absent; queries report not found (`STATUS_INVALID_HANDLE` for attribution handles). |

---

## Pointers

- Pure logic: `lib/io/` (`share.rs`, `mount.rs`, `budget.rs`)
- Kernel implementation: `kernel/io/` (`device.rs`, `file/`, `zwfile.rs`, `irp.rs`, `mdl.rs`, `mount.rs`, `fs.rs`, `raw.rs`, `completion.rs`, `csq.rs`, `startio.rs`, `paging.rs`, `shutdown.rs`)
