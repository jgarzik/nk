# Kernel Transaction Manager (`transaction`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`transaction` implements Windows' Kernel Transaction Manager (KTM) object hierarchy (`TmTm`, `TmRm`, `TmTx`, `TmEn`), two-phase commit (2PC) coordinator, resource-manager notification delivery (callback and polling), per-file transaction parameter blocks, and global freeze/thaw gating used alongside unmodified `clfs.sys`, `fltmgr.sys`, and `ntfs.sys`.

- **Pure logic (`lib/transaction/`):** `TransactionMachine` 2PC state transitions, enlistment enrollment/removal, vote-abort, and phase-completion actions (`state.rs`), plus WAL record encoding, streaming CRC, CLFS stream/container path normalization, and replay (`log.rs`) — host unit-tested across every phase.
- **Kernel glue (`kernel/transaction/`):** `mod.rs` (objects, `Tm*` kernel exports, registry, freeze gate, action dispatch), `clfs.rs` (`#![deny(unsafe_code)]`, dynamic `clfs.sys` BLF log backend with RAII `ClfsLog` and SEH-guarded calls), and `syscalls.rs` (`Nt*TransactionManager`, `Nt*ResourceManager`, `Nt*Transaction`, `Nt*Enlistment`, `Nt*Complete`, `NtFreeze/ThawTransactions`).

---

## Architecture & Flows

### KTM Object Hierarchy & Two-Phase Commit (2PC)

```mermaid
flowchart LR
    TM["TransactionManager (TM_TYPE)<br/>GUID · VirtualClock · Volatile/Log"] --> RM["ResourceManager (RM_TYPE)<br/>GUID · Callback or Notify Queue"]
    TM --> TX["Transaction (TX_TYPE)<br/>GUID · TransactionMachine · done_event"]
    RM & TX --> EN["Enlistment (EN_TYPE, deletes_at_passive)<br/>Subordinate participant holding OB refs to RM + TX"]
```

```mermaid
stateDiagram-v2
    [*] --> Active
    Active --> PrePreparing: NtCommitTransaction (waits for thaw)
    Active --> RollingBack: NtRollbackTransaction / RollbackEnlistment
    PrePreparing --> Preparing: All PrePrepareComplete
    PrePreparing --> RollingBack: Any Rollback / Enlistment dropped
    Preparing --> Committing: All PrepareComplete (or ReadOnly)
    Preparing --> RollingBack: Any Rollback / Enlistment dropped
    Committing --> Committed: All CommitComplete -> signal done_event
    RollingBack --> RolledBack: All RollbackComplete -> signal done_event
```

---

## Key Design Decisions & Invariants

- **Atomic enlistment lifecycle & WAL ordering (`kernel/transaction/mod.rs`):** `TmCreateEnlistment` fully initializes the `Enlistment` body and persists `Record::Enlist` to a log-backed TM's WAL *before* acquiring `tx.state`, enrolling in `TransactionMachine`, and publishing in `TM_REGISTRY` (recording `Record::Forget` if enrollment fails). Dropping the last enlistment reference runs `en_deleted`, which removes the enlistment from `TransactionMachine` and dispatches any resulting phase advancement or abort so a crashed/closed RM never wedges an active 2PC transaction.
- **CLFS-native BLF log backend & direct-WAL fallback (`kernel/transaction/clfs.rs`, `mod.rs`):** Whenever unmodified `clfs.sys` is loaded, log-backed TMs bind its exports dynamically via `loader::module_export` and persist KTM records natively as CLFS data records inside real `.blf` streams (`TmLogBackend::Clfs(ClfsLog)`), supporting both dedicated (`LOG:\??\C:\KTM`) and multiplexed (`LOG:\??\C:\MIXED::KTM` interleaved with RM client streams in the same `.blf` + containers) logs, provisioning at least two physical containers when newly created, appending + flushing synchronously via `ClfsReserveAndAppendLog` + `ClfsFlushToLsn`, replaying sequentially from `BaseLsn` forward via `ClfsReadLogRecord`/`ClfsReadNextLogRecord`, and compacting drained logs via `ClfsAdvanceLogBase`. Every `clfs.sys` call runs through `kcore::seh::call` with `drop_on_unwind` cleanup, and `UserMode` log creation validates parent-directory access (`SL_FORCE_ACCESS_CHECK`) before invoking kernel-mode `ClfsCreateLogFile`. When `clfs.sys` is absent (e.g. non-CLFS scenarios or arm64), log-backed TMs fall back transparently to `TmLogBackend::Direct(KernelFile)`.
- **Commit-record failure rollback & WAL recovery/compaction:** If appending the durable `Record::Commit` fails before committing, `dispatch_actions_inner` aborts the transaction and delivers `TRANSACTION_NOTIFY_ROLLBACK` to prepared RMs subscribed to rollback. `TmRecoverResourceManager` replays unresolved committed/rolled-back transactions from the active log backend, materializes live `EN_TYPE` recovery enlistments for callback RMs (and accepts `TmCommitComplete`/`TmRollbackComplete` on them), appends `Record::Forget` once completed or delivered, and advances the CLFS log base (or truncates a direct WAL file) in `maybe_compact_log` once drained.
- **Passive deletion for `EN_TYPE`:** Because `en_deleted` invokes `dispatch_actions` -> registered driver RM callbacks (`TmRmNotification`), `EN_TYPE` uses `deletes_at_passive()` (registered by `transaction::register_object_types`) so RM callbacks always run at `PASSIVE_LEVEL` even if the last enlistment reference drops at `DISPATCH_LEVEL`.
- **Per-object lock discipline & safe cores:** Internal WAL, 2PC, and recovery cores operate on safe `&TransactionManager` / `&Transaction` / `&ResourceManager` / `&Enlistment` / `ObRef<T>` references (`SafeBody` types) and `PreviousMode`, while `extern "C"` `Tm*` exports discharge raw pointers once at the boundary. `TM_REGISTRY` (`Rank::TmRegistry`), `FREEZERS` (`Rank::TmFreeze`), and per-object state locks (`Rank::TmManager`, `Rank::TmResourceManager`, `Rank::TmTransaction`, `Rank::TmEnlistment`) sit at distinct Band 1 ranks and never invert; `dispatch_actions`, RM callbacks, `KeSetEvent`, waits, and `ObRef` drops always run *outside* every KTM spinlock. Weak GUID maps (`TM_REGISTRY`), `TmInner.rms`, and `TxInner.enlistments` hold `object::Weak<T, L>` references upgraded with the lock guard witness and removed in delete procedures under the same lock, while `RmInner.recovery_enlistments` owns `ObRef<Enlistment>` handles. Empty `TM_REGISTRY` `BTreeMap`s call `.clear()` so empty root nodes never trip leak checks. All TM/RM/TX/EN objects attach explicit or default security descriptors before publishing into `TM_REGISTRY`.
- **Owner-tracked freeze/thaw gate (`FREEZERS` + `NotificationEvent`):** `NtFreezeTransactions` / `NtThawTransactions` track per-caller `FreezeHold` entries (`owner_pid`, `expires_at`, with a default 60 s safety timeout for `UserMode` callers when `thaw_timeout` is null). `transaction::on_process_exit(pid)` releases holds owned by exiting processes and expired holds are reaped automatically, preventing a crashed or misbehaving caller from wedging global commits forever. User-mode callers must hold `SeBackupPrivilege` (LUID 17); `UserMode` waits in `wait_until_thawed`, `NtGetNotificationResourceManager` (using a fixed interrupt-time deadline for relative timeouts), `NtCommitTransaction`, and `NtRollbackTransaction` propagate early wakeups (`STATUS_ALERTED`) cleanly on thread termination instead of spinning.
- **Access-right & parent validation (`kernel/transaction/syscalls.rs`):** Every KTM syscall enforces its exact Windows operation-specific access mask (`TRANSACTION_COMMIT`, `TRANSACTION_ROLLBACK`, `RESOURCEMANAGER_ENLIST`, etc.). `NtOpenResourceManager`, `NtOpenEnlistment`, and scoped `NtEnumerateTransactionObject` validate the parent TM/RM handle and verify child membership; unscoped global enumeration requires `SeBackupPrivilege` from `UserMode`.
- **Per-file transaction context:** `IO_DRIVER_CREATE_CONTEXT.TxnParameters` is stored in `io::file::TXN_PARAMETERS` (`IoGetTransactionParameterBlock`) and cleaned up on file-object deletion.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Direct-WAL fallback when `clfs.sys` is absent | When `clfs.sys` is loaded, persistent TMs store and interleave KTM records natively in `clfs.sys` BLF streams (`x86_64-clfs-ktm`); when `clfs.sys` is not loaded (e.g. arm64 or minimal scenarios), NK falls back to its compact direct-file WAL. |
| Single-phase commit & superior TMs | `NtSinglePhaseReject` and superior-TM `Nt{PrePrepare,Prepare,Commit}Enlistment` validate handle + access rights and return `STATUS_NOT_IMPLEMENTED`. |
| Unimplemented info setters & rename | `NtSetInformationTransaction` supports `TransactionPropertiesInformation` (timeout + description); unsupported info classes, `NtRenameTransactionManager`, and unimplemented TM/RM/EN setters return `STATUS_NOT_IMPLEMENTED` / `STATUS_INVALID_INFO_CLASS`. |
| `TmCurrentTransaction` | Returns null (deprecated thread-local transaction slot is not bound). |

---

## Pointers

- Pure logic: `lib/transaction/` (`state.rs`, `log.rs`)
- Kernel implementation: `kernel/transaction/` (`mod.rs`, `clfs.rs`, `syscalls.rs`), `kernel/io/file/` (`TXN_PARAMETERS`)
