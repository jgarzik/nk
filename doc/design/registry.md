# Registry (`registry`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`registry` manages the in-memory and disk-backed registry tree (`\Registry`),
REGF v1.5 hive parsing and serialization, Windows 10 `HvLE` `.LOG1`/`.LOG2`
crash-safe transaction logs, boot-time text overlays, asynchronous key-change
watches, `RtlQueryRegistryValues`, and firmware-derived hardware description
keys. Pure hive, REGF, `HvLE`/Marvin32 log, overlay, watch-matching, and
boot-service ordering logic lives in `lib/registry/`; kernel glue lives in
`kernel/registry/` and `kernel/hal/description.rs`.

## Architecture and flows

### Four-step atomic REGF v1.5 + `HvLE` flush

```text
Dirty hive pages (diffed against last primary image)
  --> 1. Write & flush alternating .LOG1 / .LOG2 HvLE entry (Marvin32 hash)
  --> 2. Increment PrimarySequence in primary base block & flush
  --> 3. Write dirty 4 KiB REGF bins to primary hive & flush
  --> 4. Set SecondarySequence = PrimarySequence in base block & flush
```

On mount (serialized under `FLUSH_LOCK`), if `PrimarySequence !=
SecondarySequence`, NK validates Marvin32 checksums in `.LOG1`/`.LOG2` and
replays the highest valid `HvLE` sequence (including `RootCellOffset`),
keeping the mount dirty and targeting the inactive `.LOG` slot on the next
flush so recovery logs are never prematurely overwritten.

## Design decisions and invariants

- **Layered boot construction and byte quotas:** At boot, `registry` loads
  `\NK\SYSTEM` (falling back to built-in keys if absent), layers
  `\NK\OVERLAY`, seeds `\Registry\Machine\HARDWARE` with Windows'
  `CmpHiveRootSecurityDescriptor`, and builds volatile `HARDWARE\DESCRIPTION`
  keys from UEFI/ACPI (`ACPI BIOS` E820/RSDP, `PCI`, `CentralProcessor\<n>`).
  `lib/registry` enforces live per-value (16 MiB) and per-hive (256 MiB)
  quotas (`STATUS_REGISTRY_QUOTA_LIMIT`), reclaiming bytes on overwrite or
  delete.
- **Volatile and link keys:** `NtCreateKey` honors `REG_OPTION_VOLATILE`
  (excluded from `save.rs`; non-volatile children fail with
  `STATUS_CHILD_MUST_BE_VOLATILE`) and `REG_OPTION_CREATE_LINK` (requiring
  `KEY_CREATE_LINK`, refused to sandboxed user callers). Creating through a
  dangling link creates and secures the target below the target's parent;
  `OBJ_OPENLINK` opens a trailing link itself, while creating over an
  existing link without `OBJ_OPENLINK` returns `STATUS_OBJECT_NAME_COLLISION`.
  Boot creates volatile `CurrentControlSet`; `NtInitializeRegistry` creates
  `\Registry\Machine\Security\SAM -> \Registry\Machine\SAM\SAM` and
  `\Registry\User\S-1-5-18 -> \Registry\User\.Default`.
- **Locking and deletion discipline:** Mounted disk hives live in `MOUNTS`
  (ordered before `HIVE`, never held across file I/O) with roots pinned
  against deletion or nested unloads. Deleting a leaf key unlinks its name
  immediately while open handles stay valid (`STATUS_KEY_DELETED`) so a
  recreated key never aliases an old handle. `KEY_TYPE` uses
  `deletes_at_passive()`, routes `SecurityProcedure` to `HIVE`'s persisted
  `Key::security`, and every mutation path marks the owning hive dirty and
  notifies watches.
- **A hive's files are opened once:** `NtLoadKey` opens the hive file by the
  path the caller gives, with the caller's `\??`, and `.LOG1` and `.LOG2`
  beside the file that was opened, by its `\Device\...` path. The mount keeps
  the three open, for nobody else, until the hive is unloaded and every flush
  goes through them: no name is looked up again. Logs that are missing are
  made at load, and one that cannot be opened fails it.
  A log that is a hard link to another file is written over, as on Windows;
  only a reparse point is refused.
- **Who may load a hive:** `SeRestorePrivilege` is all that is asked, as on
  Windows: the kernel opens the files, reads and writes them whatever their
  access lists say. A read-only attribute is taken off (unless the file has no
  other), and a medium that cannot be written refuses the load.
- **The kernel's own hives:** The boot loader's `SYSTEM` is put on its file by
  `hive::bind_hive`. A dirty file is replayed from its logs first; if they
  cannot be read it is left alone and the key is in memory only. The file is
  never written without a log: a flush opens the logs that are not open yet,
  and fails until it can. One of these hives on a medium that cannot be
  written is in memory only.
- **Unloading:** A hive is flushed first, and goes if that fails, as on
  Windows, with what was not written. Only a flush that had no memory keeps it,
  unless the unload is forced.
- **Key security:** A key without a descriptor of its own is guarded by that
  of the nearest key above it (`Hive::guard`); `\Registry` carries the one
  Windows puts on its volatile keys, so every key NK makes itself is
  read-only to all but SYSTEM and administrators.
- **A user's keys:** A user may put a symbolic link anywhere in the user's
  hive. `Hive` follows none of them out of `\Registry\User`, as Windows does
  not, and kernel code that works on a user's keys opens each once as a
  `registry::CallerKey`, with the rights of the caller's token, and does
  everything through that; the helpers that take a path are for keys only the
  system may write.
- **Key-change watches (`ZwNotifyChangeKey`):** Supports sync and async
  watches (async returns `STATUS_PENDING`, triggers once with
  `STATUS_NOTIFY_ENUM_DIR`, writes user IOSB via `DeferredUserOut`, and
  completes with `STATUS_NOTIFY_CLEANUP` on close with a zero-alloc OOM
  fallback). Opens and creates dispatch via `object::TypedParser`.
- **Safe `RtlQueryRegistryValues`:** Captures `(RelativeTo, Path)` and the
  entire caller query table up front, drops `HIVE` across every callback
  (lending NUL-terminated pool copies covered by `seh::drop_on_unwind`),
  matches Windows' continue-on-overflow and `REG_MULTI_SZ` quirks, and
  rejects unflagged `REG_EXPAND_SZ` with `STATUS_INVALID_PARAMETER`.
- **Disk-backed hive services:** Supports `NtInitializeRegistry`,
  `NtFlushKey`, and `Nt{Load,Save,Unload}Key*` up to REGF's 2 GiB cell limit,
  writing valid 4 KiB-aligned multi-bin REGF v1.5 files verified offline.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| `RTL_QUERY_REGISTRY_TYPECHECK` | Enforced when explicitly requested; no untrusted-hive distinction (`RtlQueryRegistryValues` and `Ex` share one path). |
| Hive logs that are directories | `NtLoadKey` fails with `STATUS_FILE_IS_A_DIRECTORY`. Windows loads the hive and does with the other log, or with none. |
| Hive logs that are reparse points | `NtLoadKey` refuses them with `STATUS_ACCESS_DENIED` before writing anything. Windows follows a symbolic link and writes the log to where it leads. Hard links are followed by both. |
| `RTL_REGISTRY_USER` | Resolves to `\Registry\User\.Default` (single system user). |
| Hardware description subkeys | Populates `ACPI BIOS`, `PCI`, and `CentralProcessor\<n>` only (no legacy ISA, BIOS, or video subkeys). |
