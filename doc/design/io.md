# I/O manager (`io`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`io` mediates requests between user/kernel callers and driver stacks: device
objects and attachment stacks, VPB volume mounting, file objects and handle
access checks, IRP lifecycle (dispatch, cancel, completion), fast I/O, I/O
completion ports (IOCP), direct/scatter-gather MDLs, cancel-safe queues,
`StartIo`, and the built-in RAW filesystem. Pure share-access, mount-state,
EA/quota, and bounce-budget logic lives in `lib/io/`; kernel integration
lives in `kernel/io/`.

## Architecture and flows

### IRP lifecycle (sync, async, APC, IOCP, cancel)

```text
Caller (Nt*/Zw*/IoCallDriver)
  |-- FastIoDeviceControl eligible & handled -> write IOSB, post IOCP -> return
  +-- IRP path: build IRP + buffer (BUFFERED / DIRECT MDL / NEITHER)
        --> IofCallDriver (inside critical region)
              |-- Sync inline completion  --> Stage 2 (IopCompleteRequest)
              |-- STATUS_PENDING (sync)   --> wait on event (cancel on alert)
              |-- STATUS_PENDING (async)  --> track in Thread::irp_list -> return
              +-- Concurrent IoCancelIrp  --> SeqCst swap CancelRoutine
                                                -> cancel routine -> complete
        Stage 1 (IofCompleteRequest): unwind stack completion routines
        Stage 2 (IopCompleteRequest special kernel APC in issuer's space):
          copy buffered output, unlock/free MDL, write UserIosb,
          post IOCP or queue APC, signal Event, deref objects, free IRP
```

### Open and volume mount (`IopParseDevice`)

```text
object::open_by_name -> resolves DEVICE_OBJECT + remaining filename
  --> If non-direct open on VPB device & unmounted:
        offer IRP_MN_MOUNT_VOLUME down registered FS queue
        (fs_rec returns STATUS_FS_DRIVER_REQUIRED -> IRP_MN_LOAD_FILE_SYSTEM
         -> ZwLoadDriver) -> set VPB_MOUNTED & link volume device
  --> Send IRP_MJ_CREATE (disposition, share, EA, ACCESS_STATE)
        -> STATUS_SUCCESS -> mark FO_HANDLE_CREATED -> return handle
```

## Design decisions and invariants

- **Role-typed I/O views and IRP typestate:** `IRP`, `IO_STACK_LOCATION`,
  `DEVICE_OBJECT`, and `DEVOBJ_EXTENSION` fields are accessed across
  `kernel/io/` through non-`Copy` role views (`DrvIrp`, `CompletingIrp`,
  `StackLoc`, `DevPtr`, `DevExtPtr`) with bounds-checked stack indexing and
  consuming completion ownership. Unsent NK-allocated IRPs live in `FreshIrp`
  (freeing charged buffers, locked MDLs, and the IRP on drop) and transition
  into pool-backed `SyncWait` rather than stack-pinned `KEVENT`s.
- **Device stacks and safe deletion:** Refcounts, attachment links, stack
  size, and `DeletePending` mutate under `io::device::DATABASE`.
  `IoCreateDevice` pre-allocates its `VPB` and default security descriptor
  before publishing so OOM never leaves a half-built device. Deleting a device
  with an upper filter notifies `FastIoDetachDevice` and defers freeing;
  deleting a device still attached to a lower device bugchecks immediately.
- **Volume mounting and RAW:** `VPB_LOCK` guards `VPB` flags, device links,
  and refcounts; mount/verify IRPs traverse attached filters with paging I/O
  flags, and `IoVerifyVolume` swaps in a fresh `VPB` on `STATUS_WRONG_VOLUME`.
  Built-in RAW (`\Device\RawDisk`, `RawCdRom`, `RawTape`) sits last on each
  queue and enforces share access and volume lock/dismount FSCTLs.
- **Buffer transport, EA/quota, and bounce budgets:**
  - `DO_BUFFERED_IO` / `METHOD_BUFFERED` charges a RAM-scaled bounce budget
    and copies back at most `requestor_room` bytes.
  - `DO_DIRECT_IO` / `METHOD_*_DIRECT` builds an `IoLockedMdl` pinning frames
    in NK-private storage attached to `Private.owned_mdl`, releasing pins on
    completion without trusting driver-writable MDL fields.
  - EA and quota buffers share validated parsers across `IoCheck*` and `Nt*`.
  - Synchronous file I/O serializes on `FILE_OBJECT.Lock` (`SyncFileLock`)
    using a `SeqCst` Dekker check between `Busy` and `Waiters`.
  - Scatter/gather (`NtReadFileScatter` / `NtWriteFileGather`) builds one IRP
    backed by one scatter/gather `IoLockedMdl` with full async/IOCP semantics.
- **Cancellation, reuse, and remove locks:** `IoCancelIrp` and completing
  drivers swap `CancelRoutine` with `SeqCst` paired with `Cancel`, ensuring
  exactly one side completes the IRP. `IoInitializeIrp` restores `live_refs`
  so `IoReuseIrp` preserves ownership. Per-thread `Thread::irp_list` tracks
  live async IRPs for `NtCancelIoFile*` and thread exit. `IO_REMOVE_LOCK`
  uses `SeqCst` ordering between `IoCount` and `Removed`.
- **Async completion and IOCP:** Threadless or exited-thread IRPs completing
  at `>= DISPATCH_LEVEL` defer Stage 2 to a `PASSIVE_LEVEL` worker and
  suppress user copy-out when `Tail.Overlay.Thread` is null. Packets arriving
  on an IOCP with a waiting remover hand off directly to that thread without
  signaling the port handle's waiter event.
- **Cleanup, close, and `STATUS_REPARSE`:** `IopParseDevice` runs a bounded
  32-step `STATUS_REPARSE` loop, tearing down reparsed `FILE_OBJECT`s without
  `IRP_MJ_CLEANUP`/`CLOSE`. Closing the last handle sends `IRP_MJ_CLEANUP`;
  dropping the last reference sends `IRP_MJ_CLOSE` at `PASSIVE_LEVEL`
  ([objects.md](objects.md)).
- **Fast I/O, CSQ, `StartIo`, secure devices, and shutdown:** Fast device
  control runs inside `kcore::seh::call` with probing, `SyncFileLock`, and
  IOCP posting. Also covers `IoCsq*`, `StartIo`, SDDL-backed
  `IoCreateDeviceSecure`, activity-ID IRP extensions, error-log entries, and
  ordered shutdown ([power.md](power.md)).

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Synchronous `CurrentByteOffset` | Internal kernel helpers do not auto-advance `CurrentByteOffset`; explicit or driver-maintained offsets are used. |
| `IoCreateDeviceSecure` class overrides | Stops the system if `Control\Class\{guid}\Properties` has per-class overrides. |
| `IoCreateArcName` | Returns `STATUS_NOT_SUPPORTED` (UEFI provides no ARC disk table). |
| IRP attribution / crypto extensions | Absent; queries report not found (`STATUS_INVALID_HANDLE` for attribution handles). |
