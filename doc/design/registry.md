# Registry (`registry`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`registry` manages the in-memory and disk-backed Windows registry tree (`\Registry`), REGF v1.5 hive parsing and serialization, Windows 10 `HvLE` `.LOG1`/`.LOG2` crash-safe transaction logs, boot-time text overlays, asynchronous key-change watches (`ZwNotifyChangeKey`), `RtlQueryRegistryValues` query tables, and firmware-derived hardware description keys.

- **Pure logic (`lib/registry/`):** in-memory `Hive` tree, REGF v1.5 reader (`regf.rs`), importer (`import.rs`), and writer (`save.rs`), `HvLE` + Marvin32 `.LOG1`/`.LOG2` logger & replay (`log.rs`), key/value information formatters (`info.rs`), text overlay parser (`manifest.rs`), watch matching (`notify.rs`), query-table evaluator (`query.rs`), boot-service ordering (`services.rs`).
- **Kernel glue (`kernel/registry/`):** `mod.rs`, `hive.rs`, `notify.rs`, `table.rs`, `helper.rs`, plus `kernel/hal/description.rs`.

---

## Architecture & Flows

### Four-Step Atomic REGF v1.5 + `HvLE` Flush (`kernel/registry/hive.rs`)

```mermaid
flowchart LR
    MEM["Dirty Hive Pages<br/>(diffed against last primary image)"] --> S1["1. Write & flush alternating<br/>.LOG1 / .LOG2 HvLE entry<br/>(Marvin32 hash, seed 0x82EF4D887A4E55C5)"]
    S1 --> S2["2. Bump PrimarySequence<br/>in primary base block & flush"]
    S2 --> S3["3. Write dirty 4 KiB REGF bins<br/>to primary hive & flush"]
    S3 --> S4["4. Set SecondarySequence = PrimarySequence<br/>in primary base block & flush"]
```

On mount (`log::replay_with_slot`, serialized under `FLUSH_LOCK`), if `PrimarySequence != SecondarySequence` (indicating a crash between steps 2 and 4), NK validates Marvin32 checksums in `.LOG1`/`.LOG2` and replays the highest valid `HvLE` transaction sequence — including updating the primary header's `RootCellOffset` (`base[0x24..0x28]`) — keeping the mount dirty and targeting the inactive `.LOG` slot on the next flush so recovery logs are never prematurely overwritten. Whenever Step 1 commits a log file, `flush_mount_locked` alternates `.LOG1`/`.LOG2` and advances `sequence` on post-Step-2 failures so a subsequent retry never overwrites the sole recovery log.

---

## Key Design Decisions & Invariants

- **Layered boot construction & live byte quotas:** At boot, `registry` loads the Windows-written `\NK\SYSTEM` REGF hive (or falls back to built-in keys if absent), layers `\NK\OVERLAY` (`fixtures/registry-overlay.txt` plus any scenario overlays), seeds `\Registry\Machine\HARDWARE` and its volatile skeleton subkeys with Windows' `CmpHiveRootSecurityDescriptor` (`KA` for `SY`/`BA`, `CI` `KR` for `WD`/`RC`/`AC`/LPAC so driver-created subkeys such as `HARDWARE\DESCRIPTION\System\BIOS` inherit non-admin read access instead of falling back to `Token::system()`'s default DACL), and generates volatile `\Registry\Machine\Hardware\Description\System` keys from UEFI/ACPI (`ACPI BIOS` E820 map + RSDP for `acpi.sys`, `PCI`, and `CentralProcessor\<n>` for `smss.exe`). `lib/registry` enforces live per-value (`MAX_VALUE_BYTES`, 16 MiB) and per-hive (`DEFAULT_MAX_HIVE_BYTES`, 256 MiB) byte quotas (`Error::QuotaExceeded` → `STATUS_REGISTRY_QUOTA_LIMIT`), reclaiming accounted bytes on value overwrite/delete and key deletion.
- **Volatile and link keys:** `NtCreateKey` honours `REG_OPTION_VOLATILE` and `REG_OPTION_CREATE_LINK` on a new key (an existing key opens as it is). Creating a link needs `KEY_CREATE_LINK` as well as `KEY_CREATE_SUB_KEY` on the parent, and a sandboxed user-mode caller (`Token::is_sandboxed`) may make no link, as in Windows' `CmpCheckCreateAccess`. A volatile key lives in memory only (`lib/registry/save.rs` never writes it or anything below it), and a key that is not volatile cannot be made below one (`STATUS_CHILD_MUST_BE_VOLATILE`); a link key leads to the key its `SymbolicLinkValue` names. As Windows reparses a create that ends at a link, creating through a link whose target is not there makes the target, checked and secured below the target's own parent. Under `OBJ_OPENLINK` a link at the end of the path is opened as itself (links before the end are still followed), so it can be re-pointed or deleted; asking `NtCreateKey` for a link where one is, without `OBJ_OPENLINK`, fails with `STATUS_OBJECT_NAME_COLLISION`, as in Windows' `CmpDoParseKey`. `CurrentControlSet` is a volatile link, made at every boot as on Windows. Once `NtInitializeRegistry` has loaded the other system hives it makes the two volatile links Windows' `CmpFinishSystemHivesLoad` makes: `\Registry\Machine\Security\SAM` → `\Registry\Machine\SAM\SAM` (how `lsass.exe` opens SAM) and `\Registry\User\S-1-5-18` → `\Registry\User\.Default`.
- **Locking & deletion discipline:** Mounted disk hives live in `registry::hive::MOUNTS` (ordered before `registry::HIVE`, never held across `io::file` I/O), with each mounted root pinned in `HIVE` (`hive.opened(root)`) and protected against `NtDeleteKey` / `delete_tree` and nested-mount unloads. Deleting a leaf key removes its name immediately while open key handles remain valid (returning `STATUS_KEY_DELETED` on operations until closed) so a recreated key with the same name never aliases an old handle; `KEY_TYPE` uses `deletes_at_passive()` ([LOCKING.md](../LOCKING.md)) and routes `SecurityProcedure` directly to `HIVE`'s persisted `Key::security` as the single source of truth. Every mutation path (`registry::write`, `registry::delete_tree`, `registry::delete_value`, `NtSetValueKey`, `NtDeleteValueKey`, `NtCreateKey`, `NtSetInformationKey`, `key_security_procedure`, and `RtlQueryRegistryValues` `Action::Delete`) marks the owning mounted hive dirty via `hive::mark_dirty` and notifies watches.
- **Key-change watches (`kernel/registry/notify.rs`):** Supports both synchronous and asynchronous `ZwNotifyChangeKey` (async returns `STATUS_PENDING`; one-shot trigger writes `STATUS_NOTIFY_ENUM_DIR`, sets the event, and queues any kernel work item; closing the handle completes with `STATUS_NOTIFY_CLEANUP` with a zero-allocation OOM fallback; sync blocks on a fallibly allocated `PoolArc<SyncNotify>` notification event until triggered or cancelled). Async user watches write `IO_STATUS_BLOCK` via `DeferredUserOut`. Triggered uniformly by `ZwSetValueKey`, `ZwDeleteValueKey`, key create/delete, `NtSetInformationKey(KeyWriteTimeInformation)` (`CHANGE_ATTRIBUTES`), `NtSetSecurityObject` (`CHANGE_SECURITY`), `RtlWriteRegistryValue`/`RtlDeleteRegistryValue`, and `RtlQueryRegistryValues` `Action::Delete`. Registry opens and creates dispatch through `object::TypedParser` implemented for `KeyParseContext` rather than raw `*mut c_void` context casts.
- **Safe `RtlQueryRegistryValues` (`kernel/registry/table.rs`):** Captures `(RelativeTo, Path)` into `RelativeTarget` and the entire caller query table into `CapturedQuery` at the `extern "C"` boundary (so callbacks mutating the table cannot affect the in-progress walk), holds the top key via `PinnedKey`, drops `registry::HIVE` across every callback (lending pool copies with guaranteed NUL terminators, freed via `seh::drop_on_unwind` on SEH unwind), matches Windows' `STATUS_BUFFER_TOO_SMALL` continue-on-overflow and `REG_MULTI_SZ` extra-terminator quirks, and rejects unflagged `REG_EXPAND_SZ` with `STATUS_INVALID_PARAMETER` as Windows 10 does.
- **Disk-backed hive services (`kernel/registry/hive.rs`):** A hive file may be as large as the format addresses (`log::MAX_HIVE_BYTES`: the base block plus 2 GiB of cells, an installed Windows 10's SOFTWARE hive being past 64 MiB), its image reserved fallibly. Supports `NtInitializeRegistry`, `NtFlushKey`, and the `Nt{Load,Save,Unload}Key*` family, writing valid 4 KiB-aligned multi-bin REGF v1.5 files (`nk`/`vk`/`lh`/`ri`/`sk`/`db` cells) verified offline by host parsers. All `KernelFile` I/O frames are covered by `seh::drop_on_unwind`, and `FlushCommitGuard` guarantees alternating `LogSlot` / sequence advancement on Step 2+ failure or SEH unwind.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| `RTL_QUERY_REGISTRY_TYPECHECK` | Enforced when explicitly requested; no untrusted-hive distinction (`RtlQueryRegistryValues` and `Ex` share one path). |
| `RTL_REGISTRY_USER` | Always resolves to `\Registry\User\.Default` (single system user). |
| Hardware description extras | Populates `ACPI BIOS`, `PCI`, and `CentralProcessor\<n>` only (no legacy `ISA`, BIOS, or video subkeys). |

---

## Pointers

- Pure logic: `lib/registry/` (`regf.rs`, `import.rs`, `save.rs`, `log.rs`, `info.rs`, `manifest.rs`, `notify.rs`, `query.rs`, `services.rs`)
- Kernel implementation: `kernel/registry/` (`mod.rs`, `hive.rs`, `notify.rs`, `table.rs`, `helper.rs`), `kernel/hal/description.rs`
