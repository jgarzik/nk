# Objects, references, and handles (`object`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`object` owns kernel object lifetimes (pointer and handle reference counts),
built-in and driver-created `OBJECT_TYPE`s, the hierarchical object namespace
(`\Device`, `\Driver`, `\GLOBAL??`, `\Sessions`, private namespaces), symbolic
links, parse-procedure dispatch into filesystems and the registry, and
per-process and kernel handle tables. Pure header cookie rules, namespace tree
traversal, handle-table allocation, boundary-descriptor keys, and deduplicated
security descriptors live in `lib/object/`; kernel glue lives in
`kernel/object/`.

## Architecture and flows

### Object block layout and name resolution (`object::open_by_name`)

```text
Pool allocation: [ OBJECT_HEADER_NAME_INFO (opt) | OBJECT_HEADER | Object Body ]

object::open_by_name(path, root_handle, access, mode)
  --> Walk NAMESPACE (honoring OBJ_CASE_INSENSITIVE & OB_TYPE_CASE_INSENSITIVE;
      up to 63 symlinks; track traversed SymbolicLinkAccessMask caps)
        |-- Missing dir / leaf      -> STATUS_OBJECT_{PATH,NAME}_NOT_FOUND
        |-- DEVICE_OBJECT / FILE    -> Parse procedure (io::file::parse_*)
        |-- \Registry Key           -> TypedParser (registry::open)
        +-- Ordinary named object   -> SeAccessCheck (UserMode / FORCE_ACCESS)
                                       -> cap by symlink mask -> open handle
```

## Design decisions and invariants

- **Typed lifetimes (`ObRef<T>`, `Weak<T, L>`, `SafeBody`):** Internal lookups
  return RAII `ObRef<T>` handles (`Send + Sync` for `TypedBody`) rather than
  manual refcount pairs; back-pointers stored under a lock use `Weak<T, L>`,
  whose upgrade requires a `LockWitness<L>` proof and unlinking in the
  target's delete procedure under that lock. `SafeBody` types register via
  `Kind<T>::register*` (refusing driver `ObCreateObject`) and construct in
  place via `ObInit<T>` with driver-visible embedded structs wrapped in
  `Opaque<T>`. Newly inserted named objects return `#[must_use] PendingName`,
  rolling back on drop unless committed after handle publication.
  `OBJECT_HEADER.TypeIndex` is cookie-obfuscated and `OBJECT_HEADER.Reserved`
  holds a per-boot authentication tag verified lock-free at `DISPATCH_LEVEL`.
- **Built-in and driver object types (`TYPE_META`):** Built-in `OBJECT_TYPE`
  statics carry Windows 10's exact generic mapping, `ValidAccessMask`,
  `InvalidAttributes`, pool type, default charges, and PDB-verified flags
  (including `OB_TYPE_CASE_INSENSITIVE`). Each subsystem registers its own
  type procedures during boot, keeping `object` decoupled from `io`,
  `registry`, and `process`. Driver-supplied `POBJECT_TYPE` pointers are
  validated against the static and `MADE` type tables before dereference.
- **Waits on handles:** `waitable_dispatcher` resolves the waitable dispatcher
  per type (the object itself, file event, IOCP queued event, transaction
  outcome event, a debug object's event, or the shared always-signaled event
  for types without a state, such as sections and directories). Multi-object
  waits validate count, wait type, caller memory, each handle, and duplicate
  objects in wait-all in Windows 10's order and reject self process/thread
  pseudo-handles or IOCPs in wait-all.
- **Keyed events** (`kernel/object/keyed_event.rs`): a thread that waits and
  one that releases meet at a key of their process; `lib::object::keyed` keeps
  the line of those who came first. Each brings its own event, so nothing is
  waited for in the object, whose handle is always signalled. A caller
  without a handle meets at `\KernelObjects\CritSecOutOfMemoryEvent`.
- **Two handle spaces and kernel-handle protection:** Each user process owns
  `EPROCESS.ObjectTable` (marked closed on teardown so concurrent
  `NtDuplicateObject` calls cannot repopulate it); System owns the global
  kernel handle table (high bit set). Internal callers hold kernel handles via
  RAII `KernelHandle` / `PendingHandle`. Every handle masks granted rights
  through `ObjectType::handle_access` (`ValidAccessMask |
  ACCESS_SYSTEM_SECURITY`). User-mode callers cannot reference kernel handles
  or close protected handles.
- **Audit on close:** A handle opened with an `ACCESS_STATE` whose
  `GenerateOnClose` is set carries `Attributes::audit_on_close` for life.
  Duplicates and inherited copies carry it too, whatever attributes they are
  given; it is bit 2 of `HandleAttributes` and what
  `ObQueryObjectAuditingByHandle` reports. NK itself audits nothing, so only
  a driver's access state sets it.
- **Access checks, `NtDuplicateObject`, and `OBJ_EXCLUSIVE`:** User-mode and
  `OBJ_FORCE_ACCESS_CHECK` opens run `SeAccessCheck` (handing `UserMode` to
  typed internal parsers like `registry`). `SymbolicLinkAccessMask` caps
  explicitly requested rights before parse procedures run and intersects final
  granted access (including `MAXIMUM_ALLOWED`). `NtDuplicateObject` checks
  non-`DUPLICATE_SAME_ACCESS` expansion in `UserMode` against the object's SD
  (refusing expansion on `FILE_TYPE`/`KEY_TYPE`, allowing expansion when no SD
  is attached, rejecting reserved bits `0x00E0_0000`, granting `0` for
  `MAXIMUM_ALLOWED`), enforces `OBJ_PROTECT_CLOSE`, rejects `OBJ_EXCLUSIVE`,
  and closes source on `DUPLICATE_CLOSE_SOURCE` even when duplication fails.
- **Private namespaces:** A private namespace is an unnamed directory indexed
  by the canonical key of its boundary descriptor (`lib/object/boundary.rs`:
  name, sorted SIDs, integrity label, `< 32768` B). User-mode creators must
  hold every boundary SID and at least the boundary integrity label; opens
  check only the directory's SD. Objects in unreachable directories report
  names under `\...`.
- **Shadow directories:** A directory made with a shadow
  (`NtCreateDirectoryObjectEx`) holds a reference on it for as long as it
  lives. A lookup that misses a component goes on in the shadow, and in the
  shadow's own; creation and enumeration see a directory's own entries only
  (`lib/object/tree.rs`).
- **Deferred passive deletion:** Any `ObjectType` with a `DeleteProcedure`
  defers final deletion to a `PASSIVE_LEVEL` worker when the last reference
  drops above `PASSIVE_LEVEL` or under a spin/inner-passive lock, unless the
  type opted into `delete_at_dispatch: true` ([LOCKING.md](../LOCKING.md)).
- **Namespace and sessions:** Boot seeds `\Device`, `\Driver`, `\FileSystem`,
  `\GLOBAL??` (with the links `Global` and `GLOBALROOT` in it),
  `\BaseNamedObjects`, `\KernelObjects`, `\Security` (with
  `\Security\TRKWKS_EVENT`), `\DosDevices -> \??`, `\UMDFCommunicationPorts`,
  and per-session `\Sessions\<id>\BaseNamedObjects`.
- **DOS device maps** (`kernel/object/dos_devices.rs`): `\??` is no entry of
  the root but the directory of whoever asks: `\GLOBAL??` for SYSTEM's logon
  session, and for any other `\Sessions\0\DosDevices\<logon id>`, a
  directory whose shadow is `\GLOBAL??`. It is made when a path of the session
  first comes to `\??`, and goes with the logon session. A session the
  reference monitor was not told of has none and sees `\GLOBAL??`.
  `ProcessDeviceMap` gives a process another directory instead, and that one
  `\GLOBAL??` as its shadow; a directory made with a shadow is refused. The
  processes it makes do not inherit it, as on Windows. A thread
  that impersonates uses its token's session, unless
  `OBJ_IGNORE_IMPERSONATED_DEVICEMAP` is given; a token worn at a lower level
  than impersonation is refused. The namespace reads a path without knowing
  whose `\??` it is, and again if it comes there, so that finding out costs
  the other paths nothing. Device interface links are made in `\GLOBAL??`
  whoever enables the interface.
- **Creation by a caller** (`object::Creation`): the access checks of the
  directories a new name's path leads through cannot be made with the
  namespace locked, and a link or a device map on the way can change before
  the insertion. The insertion, under the exclusive lock, goes ahead only if
  the path leads through the directories that were checked, and has them
  checked anew otherwise.
- **Whose `\??`** (`dos_devices::Whose`): what the kernel opens for itself
  (driver and system images, a paging file, its registry hives) is looked for
  in `\GLOBAL??`, whichever thread it runs on, so that no caller leads it to a
  file of its own by a link in its own directory. `object::lookup` and
  `KernelFile::open_kernel` do so; a path a caller or a driver gives is read
  with the running thread's, by `object::lookup_for_caller`,
  `KernelFile::open_for_driver` and every service.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Chains of shadow directories | Any number can be put behind one another, as on Windows, but one look-up looks in `lib::object::tree::MAX_SHADOW_STEPS` shadows at most and then fails with `STATUS_INSUFFICIENT_RESOURCES`, so that the namespace is not locked for as long as a caller likes. Windows goes on to the end. |
| Case sensitivity | Attribute-bearing OB operations honor `OBJ_CASE_INSENSITIVE` and `OB_TYPE_CASE_INSENSITIVE` (`Device`, `Key`, `Directory`, `SymbolicLink`, `Driver`, `File`) gated on `ObCaseInsensitive` (matching Windows 10); kernel-internal helpers without caller attributes compare case-insensitively. |
| Type statistics & object lists | `OBJECT_TYPE` counts and global object lists are zeroed; `OBJECT_TYPE` instances live forever once created. |
| Type indices | Each type's index is its slot in NK's table rather than Windows' fixed index. |
| Charges | `NtQueryObject` reports the type's default charges rather than per-creator charges. |
