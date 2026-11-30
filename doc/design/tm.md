# Kernel Transaction Manager (`tm`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`tm` implements Windows' Kernel Transaction Manager (KTM) object hierarchy (`TmTm`, `TmRm`, `TmTx`, `TmEn`), two-phase commit (2PC) coordinator, resource-manager notification delivery (callback and polling), per-file transaction parameter blocks, and global freeze/thaw gating used alongside unmodified `clfs.sys`, `fltmgr.sys`, and `ntfs.sys`.

- **Pure logic (`lib/tm/state.rs`):** `TransactionMachine` 2PC state transitions, enlistment enrollment/removal, vote-abort, and phase-completion actions (host unit-tested across every phase).
- **Kernel glue (`kernel/tm/`):** `mod.rs` (objects, `Tm*` kernel exports, registry, freeze gate, action dispatch) and `syscalls.rs` (`Nt*TransactionManager`, `Nt*ResourceManager`, `Nt*Transaction`, `Nt*Enlistment`, `Nt*Complete`, `NtFreeze/ThawTransactions`).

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

- **Atomic enlistment lifecycle (`kernel/tm/mod.rs`):** `TmCreateEnlistment` fully initializes the `Enlistment` body *before* acquiring `tx.state`, then enrolls it in `TransactionMachine` and appends it to `tx.enlistments` under a single lock hold (never exposing an enrolled ID without a live pointer, and keeping the enrollment atomic with phase checks). Dropping the last enlistment reference runs `en_deleted`, which removes the enlistment from `TransactionMachine` and dispatches any resulting phase advancement or abort so a crashed/closed RM never wedges an active 2PC transaction.
- **Passive deletion for `EN_TYPE`:** Because `en_deleted` invokes `dispatch_actions` -> registered driver RM callbacks (`TmRmNotification`), `EN_TYPE` is marked `deletes_at_passive()` in `kernel/ob/object.rs` so RM callbacks always run at `PASSIVE_LEVEL` even if the last enlistment reference drops at `DISPATCH_LEVEL`.
- **Per-object lock discipline:** `TM_REGISTRY` (GUID lookup maps for `NtOpen*`/`NtEnumerateTransactionObject`) and per-object state locks share `Rank::FsContexts` and never nest; `dispatch_actions`, RM callbacks, `KeSetEvent`, waits, and `object::dereference` always run *outside* every KTM spinlock. Empty `TM_REGISTRY` `BTreeMap`s call `.clear()` so empty root nodes never trip leak checks.
- **Freeze/thaw gate (`FREEZE_COUNT` + `NotificationEvent`):** `NtFreezeTransactions` / `NtThawTransactions` coordinate a real `NotificationEvent` gate (`wait_until_thawed`) blocking `NtCommitTransaction` until thawed while avoiding holding any ranked spinlock across `KeResetEvent`/`KeSetEvent`. User-mode callers must hold `SeBackupPrivilege` (LUID 17); `UserMode` waits in `wait_until_thawed`, `NtGetNotificationResourceManager` (using a fixed interrupt-time deadline for relative timeouts), `NtCommitTransaction`, and `NtRollbackTransaction` propagate early wakeups (`STATUS_ALERTED`) cleanly on thread termination instead of spinning.
- **Access-right & parent validation (`kernel/tm/syscalls.rs`):** Every KTM syscall enforces its exact Windows operation-specific access mask (`TRANSACTION_COMMIT`, `TRANSACTION_ROLLBACK`, `RESOURCEMANAGER_ENLIST`, etc.). `NtOpenResourceManager`, `NtOpenEnlistment`, and scoped `NtEnumerateTransactionObject` validate the parent TM/RM handle and verify child membership; unscoped global enumeration requires `SeBackupPrivilege` from `UserMode`.
- **Per-file transaction context:** `IO_DRIVER_CREATE_CONTEXT.TxnParameters` is stored in `io::file::TXN_PARAMETERS` (`IoGetTransactionParameterBlock`) and cleaned up on file-object deletion.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Persistent log-backed TM recovery | Volatile (in-memory) TMs recover cleanly; persistent log-backed `NtRecoverTransactionManager` returns `STATUS_NOT_IMPLEMENTED` (CLFS log replay for KTM crash recovery is Phase 13). |
| Single-phase commit & superior TMs | `NtSinglePhaseReject` and superior-TM `Nt{PrePrepare,Prepare,Commit}Enlistment` validate handle + access rights and return `STATUS_NOT_IMPLEMENTED`. |
| Unimplemented info setters & rename | `NtSetInformationTransaction` supports `TransactionPropertiesInformation` (timeout + description); unsupported info classes, `NtRenameTransactionManager`, and unimplemented TM/RM/EN setters return `STATUS_NOT_IMPLEMENTED` / `STATUS_INVALID_INFO_CLASS`. |
| Freeze/thaw timeouts | `NtFreezeTransactions` timeout parameters are not currently enforced as auto-thaw timers. |

---

## Pointers

- Pure logic: `lib/tm/state.rs`
- Kernel implementation: `kernel/tm/` (`mod.rs`, `syscalls.rs`), `kernel/io/file.rs` (`TXN_PARAMETERS`)
