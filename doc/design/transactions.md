# Kernel transaction manager (`transaction`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`transaction` implements Windows' Kernel Transaction Manager (KTM) object
hierarchy (`TmTm`, `TmRm`, `TmTx`, `TmEn`), two-phase commit (2PC)
coordinator, resource-manager notification delivery (callback and polling),
per-file transaction parameter blocks, and global freeze/thaw gating used
alongside `clfs.sys`, `fltmgr.sys`, and `ntfs.sys`. Pure 2PC state-machine
and WAL/CLFS-path logic lives in `lib/transaction/`; kernel objects, dynamic
`clfs.sys` log backend, and syscalls live in `kernel/transaction/`.

## Architecture and flows

### Object hierarchy and 2PC state machine

```text
TransactionManager (TM_TYPE: GUID, VirtualClock, Volatile or Log-backed)
  |-- ResourceManager (RM_TYPE: GUID, Callback or Notify Queue) --+
  +-- Transaction (TX_TYPE: GUID, TransactionMachine, done_event)-+-> Enlistment
                                                                      (EN_TYPE)

Active --[NtCommitTransaction (waits for thaw)]--> PrePreparing
  |--[All PrePrepareComplete]--> Preparing
  |     |--[All PrepareComplete / ReadOnly]--> Committing
  |     |     --[All CommitComplete]---------> Committed
  |     +--[Rollback / Enlistment drop]------> RollingBack
  +--[Rollback / Enlistment drop]------------> RollingBack
Active --[NtRollbackTransaction]-------------> RollingBack
RollingBack --[All RollbackComplete]---------> RolledBack
```

## Design decisions and invariants

- **Atomic enlistment and WAL ordering:** `TmCreateEnlistment` initializes
  the `Enlistment` and appends `Record::Enlist` to a log-backed TM's WAL
  before locking `tx.state`, enrolling in `TransactionMachine`, and publishing
  in `TM_REGISTRY` (writing `Record::Forget` on enrollment failure). Dropping
  the last enlistment reference removes it from `TransactionMachine` and
  advances or aborts the transaction so a dead RM never wedges 2PC.
- **CLFS-native `.blf` logs with direct-WAL fallback:** When `clfs.sys` is
  loaded, log-backed TMs bind its exports dynamically and persist KTM records
  inside real `.blf` streams (dedicated `LOG:\??\C:\KTM` or multiplexed
  `LOG:\??\C:\MIXED::KTM` interleaved with RM streams), provisioning at least
  two containers, flushing via `ClfsFlushToLsn`, replaying sequentially on
  recovery, and compacting drained logs via `ClfsAdvanceLogBase`. All
  `clfs.sys` calls run through `kcore::seh::call` with `drop_on_unwind`, and
  `UserMode` log creation validates parent-directory access first. When
  `clfs.sys` is absent (e.g., arm64), log-backed TMs fall back transparently
  to a compact direct-file WAL.
- **Commit-record rollback and recovery:** If appending the durable
  `Record::Commit` fails, NK aborts the transaction and notifies prepared RMs
  to roll back. `TmRecoverResourceManager` replays unresolved outcomes,
  materializes live recovery enlistments for callback RMs, appends
  `Record::Forget` upon completion, and compacts drained logs.
- **Passive deletion for `EN_TYPE`:** Because enlistment teardown invokes
  driver RM callbacks, `EN_TYPE` uses `deletes_at_passive()` so callbacks
  always run at `PASSIVE_LEVEL`.
- **Lock discipline:** `TM_REGISTRY`, `FREEZERS`, and per-object state locks
  occupy distinct ascending Band 1 ranks ([LOCKING.md](../LOCKING.md));
  action dispatch, RM callbacks, waits, and `ObRef` drops run outside every
  KTM spin lock. Weak GUID and child maps hold `object::Weak` upgraded under
  their guarding lock and unlinked in delete procedures.
- **Owner-tracked freeze/thaw gate:** `NtFreezeTransactions` /
  `NtThawTransactions` track per-caller `FreezeHold` entries (60 s default
  safety timeout for `UserMode`, `SeBackupPrivilege` required); process exit
  and expiry automatically release holds so a crashed caller cannot wedge
  global commits. `UserMode` waits propagate `STATUS_ALERTED` on thread exit.
- **Access and parent checks:** KTM syscalls enforce operation-specific access
  masks and verify parent TM/RM membership; unscoped global enumeration
  requires `SeBackupPrivilege` in `UserMode`. Per-file `TxnParameters` live
  on the file object and clean up on file deletion.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Direct-WAL fallback | Uses `clfs.sys` BLF streams whenever loaded; falls back to direct-file WAL when `clfs.sys` is absent. |
| Single-phase commit & superior TMs | `NtSinglePhaseReject` and superior-TM `Nt{PrePrepare,Prepare,Commit}Enlistment` validate handle/access and return `STATUS_NOT_IMPLEMENTED`. |
| Unimplemented setters & rename | `NtSetInformationTransaction` supports `TransactionPropertiesInformation`; unsupported classes and `NtRenameTransactionManager` return `STATUS_NOT_IMPLEMENTED` / `STATUS_INVALID_INFO_CLASS`. |
| `TmCurrentTransaction` | Returns null (deprecated thread-local transaction slot is unbound). |
