# Objects, References & Handles (`object`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`object` owns kernel object lifetimes (pointer and handle reference counts), built-in and driver-created `OBJECT_TYPE`s, the hierarchical object namespace (`\Device`, `\Driver`, `\GLOBAL??`, `\Sessions`, etc.), symbolic links, parse-procedure dispatch into filesystems and the registry, and per-process/kernel handle tables.

- **Pure logic (`lib/object/`):** cookie-encoded `OBJECT_HEADER` type-index rules (`header.rs`), namespace tree & symlink traversal (`tree.rs`), handle table slot allocation & access checks (`handles.rs`), deduplicated security descriptor store (`descriptors.rs`).
- **Kernel glue (`kernel/object/`):** `mod.rs`, `object.rs`, `handle.rs`, `directory.rs`, `event.rs`, `security.rs`.

---

## Architecture & Flows

### Object Memory Block & Name Resolution (`object::open_by_name`)

```mermaid
flowchart LR
    subgraph BLK["Pool Allocation for a Named Kernel Object"]
        NI["OBJECT_HEADER_NAME_INFO (optional)"] --- HDR["OBJECT_HEADER<br/>PointerCount · HandleCount · TypeIndex (cookie)<br/>SecurityDescriptor · NextToFree"] --- BODY["Object Body<br/>(FILE_OBJECT, KEVENT, EPROCESS, Key, ...)"]
    end
```

```mermaid
flowchart TD
    PATH["object::open_by_name(path, root_handle, access, mode)"] --> WALK["Walk object::NAMESPACE (case-insensitive)<br/>Follow up to 8 symbolic links"]
    WALK -->|"Missing dir / leaf"| ERR["STATUS_OBJECT_PATH_NOT_FOUND /<br/>STATUS_OBJECT_NAME_NOT_FOUND"]
    WALK -->|"Hits DEVICE_OBJECT or FILE_OBJECT"| P_IO["Parse procedure -> io::file::parse_device / parse_file<br/>(remaining path becomes FILE_OBJECT.FileName)"]
    WALK -->|"Hits \Registry Key"| P_CM["Parse procedure -> registry::open (registry hive)"]
    WALK -->|"Hits ordinary named object"| CHK["UserMode or OBJ_FORCE_ACCESS_CHECK?<br/>-> object::check_access (SeAccessCheck)"]
    CHK --> HND["Grant mapped rights -> insert into Process or Kernel HandleTable"]
```

---

## Key Design Decisions & Invariants

- **Reference-counted RAII (`ObRef<T>`, `object::Weak<T, L>`) & typed bodies (`kernel/object/object.rs`):** Every internal lookup (`object::handle::reference`, `object::lookup`) returns a typed `ObRef<T>` (`Send + Sync` when `T: TypedBody`; `SafeBody: Send + Sync` gates `Deref<Target = T>`) that drops its pointer reference on every exit path (`into_raw` / `into_typed_raw` transfers ownership explicitly), and raw `object::{reference,dereference}` calls are strictly confined to `kernel/object/` (`ob-ref-confinement`, `raw_ob_ref_deref = 0`). Back-pointers stored under a lock use `object::Weak<T, L>` (`Clone + Copy`, `unsafe fn upgrade(&self, witness)` requiring a `nk_kcore::LockWitness<L>` proof from the guarding `SpinLock` or `PushLock` and residency in the registry unlinked by the target object's `DeleteProcedure` under that exact lock; used by `PspCidTable`, `IoCompletion` worker-factory bindings, `TOKEN_REGISTRY`, and KTM registries). `ObRef::body()` has been deleted (`dot_body = 0`); all callers use typed `ObRef<T>` methods (`addr`, `ptr_eq`, `object_type`, `is`, `downcast`, `query_name`, `check_access`, `set_security`, `security_descriptor`, `waitable_dispatcher`, `handle_count`, etc.) rather than lowering back to raw `*mut u8`. Namespace opens pass a typed `object::ParseContext` (`None`, `Typed(&mut dyn TypedParser)` for NK-internal parsers such as registry keys while keeping `object` decoupled from `registry`, `Io(&UnsafeCell<OpenPacket>)`, or `Driver(DriverParseContext)` at the C ABI edge) and security descriptor reads expose immutable `&[u8]` slices via `SdRef::bytes(&self)` with no raw pointer escape. Driver-visible structs embedded inside a `SafeBody` struct or static live in `object::object::Opaque<T>` (`UnsafeCell` + `PhantomPinned`, `const fn zeroed()`, `Send + Sync` only for `T: ForeignAbi`, covering `KEVENT`, `KWAIT_BLOCK`, `KTIMER`, `KTIMER2`, `KDPC`, `LIST_ENTRY`, `WORK_QUEUE_ITEM`, `ERESOURCE`, `EX_RUNDOWN_REF`, `KENTROPY_TIMING_STATE`). Every `SafeBody` type registers via `Kind<T>::register` or `Kind<T>::register_plain` (tying `T` to its destructor, refusing raw `object::create`, and refusing driver `ObCreateObject`) and constructs in place exclusively via safe `ObInit<T>` (`InitValue` for `Unpin` bodies, `InitPinned` for `!Unpin`/`Opaque`-bearing bodies) through `create_in_place` / `try_create_in_place` / `create_named_in_place` / `try_create_named_in_place`. Newly inserted named objects are wrapped in `#[must_use] object::PendingName<T>`, which rolls back the namespace entry on drop unless committed after handle publication. Rights-checked handle lookups return `object::handle::Granted<T, R>`. `OBJECT_HEADER.TypeIndex` is obfuscated with a per-boot cookie and header address byte (`nk_object::header`), and `OBJECT_HEADER.Reserved` carries a per-boot authentication tag published only after body initialization completes and verified lock-free in `verified_block_of_type` (safe at `DISPATCH_LEVEL` without touching `memory::pool::POOL`).
- **Built-in & driver-created object types (unified `TYPE_META` & decoupled callback registration):** Every `OBJECT_TYPE` carries Windows' layout and generic access mapping (`GenericRead`/`Write`/`Execute`/`All`). Exported `.data` `ObjectType` statics live in `kernel/object/object.rs` with per-type metadata (`nk_private`, `safe_body`, `delete_at_dispatch`) stored in a single `BootOnce` `TYPE_META` table; each subsystem (`kcore`, `process`, `security`, `io`, `registry`, `memory`, `executive`, `alpc`, `transaction`) registers its own `TypeProcedures` (`open`, `close`, `delete`, `security`, `query_name`, `parse`, `wait_target`, `nk_private`, `delete_at_dispatch`) via `Kind<T>::register*` or `ObjectType::register_procedures` during boot in `kernel/main.rs` — including `DEVICE_TYPE`'s `SecurityProcedure`, keeping `object::security` decoupled from `io::device`. Driver-supplied `POBJECT_TYPE` pointers passed to `ObCreateObject`, `ObAssignSecurity`, `ObReferenceObjectByName`, and `ObOpenObjectByName` are validated against the known static and `MADE` type tables via `ObjectType::from_driver_addr` without dereferencing untrusted pointers. Drivers can register custom types (`ObCreateObjectType`, e.g., `pcw.sys`) and allocate instances via `ObCreateObject`. All canonical `OBJ_*` attribute masks live in `lib/ntabi/ob.rs` (enforced by `tools/test_arch.py`).
- **A type's initializer is Windows' table:** each built-in type's generic mapping, valid access mask, invalid attributes, `SecurityRequired` and `MaintainHandleCount` flags, pool type and default charges are the numbers Windows 10 reports for the type of the same name (`NtQueryObject`, `ObjectTypesInformation`); `ob.type-rights` holds the table and fails a type whose name Windows does not have. The valid mask is its own number, not the mapping's "all". The flag bits are the ones the kernel's public symbols name (`lib/ntabi/pdb.rs` checks them).
- **Waits on handles (`kernel/object/event.rs`):** `waitable_dispatcher` says what a wait on a handle waits on, per type: the object itself for dispatcher objects, a file object's event, a completion port's "packet queued" event, a transaction's outcome event, and for a section or a wait completion packet the one always-signaled event Windows shares between all types without a wait state. `NtWaitForMultipleObjects`, `NtWaitForMultipleObjects32` and `ObWaitForMultipleObjects` share `wait_shape` and `wait_on_handles`, whose order of checks and statuses were measured on Windows 10 (`ob.wait-handles.*`): count, kind of wait, the caller's memory, each handle in turn, and last a repeated object in a wait for all. A wait on several handles takes neither the caller's own process and thread pseudo-handles nor, when it is for all, a completion port.
- **Two handle spaces & kernel-handle protection (`kernel/object/handle.rs`):** Each user process owns a private `EPROCESS.ObjectTable` (marked `closed` during `close_all_handles` so concurrent `NtDuplicateObject` calls cannot re-populate a terminating table); System owns the global kernel handle table (high bit `0x8000_0000_0000_0000` set). Internal callers outside `kernel/object/` open kernel handles through RAII `#[must_use] KernelHandle` (`open` / `adopt` / `into_handle`, closing on drop through the appropriate table) or `PendingHandle`; raw-body `handle::open*` is `pub(in crate::object)` (`handle-open-confinement`, `raw_handle_open = 0`). `NtCurrentProcess()` (`-1`) and `NtCurrentThread()` (`-2`) are pseudo-handles. User-mode callers cannot reference kernel handles (`STATUS_INVALID_HANDLE`), cannot close protected handles (`STATUS_HANDLE_NOT_CLOSABLE`; kernel close bugchecks `INVALID_KERNEL_HANDLE`), and are held to each handle's granted access mask.
- **Live DOS device map (`object::query_dos_device_map`):** `NtQueryInformationProcess(ProcessDeviceMap)` queries live drive-letter symlinks (`A:`..`Z:`) in `\GLOBAL??` / `\??` rather than hardcoding `C:`.
- **`NtQueryObject` writes Windows' bytes:** the layouts of `OBJECT_BASIC_INFORMATION`, `OBJECT_NAME_INFORMATION`, `OBJECT_TYPE_INFORMATION` and the list of every type are built as bytes in `lib/object/query.rs`, whose host tests hold each field's offset and each size rule as measured on Windows 10 (the basic information only for a buffer of exactly its size; a name's header, characters and terminator; a type's 104 bytes and name rounded up to eight). `object::directory::query_object` gathers the numbers; `ob.query-object` holds the statuses and return lengths.
- **Access checks & `OBJ_EXCLUSIVE`:** User-mode opens and kernel-mode opens carrying `OBJ_FORCE_ACCESS_CHECK` run `object::check_access` (`SeAccessCheck`) against the object's security descriptor (failing closed if a custom `SecurityProcedure` fails); ordinary kernel opens bypass DACL checks (matching Windows). As in Windows' `ObpLookupObjectName`, an NK-internal (typed) parse procedure, such as the registry's, is handed `UserMode` under `OBJ_FORCE_ACCESS_CHECK`, so what it creates is checked as well. The new object's owner and SACL are still validated by the thread's previous mode, as in `RtlpNewSecurityObject`, so a kernel caller may name any owner. The parse procedures drivers and the I/O manager register still receive the caller's mode. `NtDuplicateObject` and `ObDuplicateObject` authorize non-`DUPLICATE_SAME_ACCESS` requests in `UserMode` through `object::check_access` against the object's security descriptor (and cap to `info.granted` when no DACL is present), and close source handles in the source process table on `DUPLICATE_CLOSE_SOURCE`. Exclusive objects (`OBJ_EXCLUSIVE`) track owner PIDs in `object::object::EXCLUSIVE_OWNERS` (`Rank::TableLeaf`).
- **Deferred passive deletion (`ObjectType::deletes_at_passive`):** Safe-by-default: any `ObjectType` with a `DeleteProcedure` whose last pointer reference drops above `PASSIVE_LEVEL` or while holding a spin lock is pushed onto a lock-free `NextToFree` list and kicked via a static `KDPC` (`Rank::DpcQueue`) that queues `DEFERRED_WORK` at `DISPATCH_LEVEL` with `held_depth() == 0`, deleting objects on a `PASSIVE_LEVEL` worker thread (matching Windows' `ObpDeferObjectDeletion`), unless the type explicitly opted into `delete_at_dispatch: true` in `TYPE_META` (`THREAD`, `DEVICE`, `MUTANT`, `TOKEN`, `IO_COMPLETION`, `WAIT_COMPLETION_PACKET`; `CALLBACK` has no `DeleteProcedure`).
- **Namespace & sessions:** Boot creates `\Device`, `\Driver`, `\FileSystem`, `\GLOBAL??`, `\BaseNamedObjects`, `\KernelObjects`, `\?? -> \GLOBAL??`, `\DosDevices -> \??`, and per-session directories under `\Sessions\<id>\BaseNamedObjects`. Before any driver starts, the I/O manager adds `\UMDFCommunicationPorts` (`io::service`, as Windows' `IopCreateUmdfDirectory`), whose DACL gives SYSTEM and the WUDF service SID full access. `services.exe` creates `\UMDFCommunicationPorts\WUDF` and exits if it cannot. Permanent objects (`OBJ_PERMANENT`) stay linked by the directory; temporary objects vanish from the namespace when their last handle closes. `ObQueryNameString` builds a name by walking `OBJECT_HEADER_NAME_INFO.Directory` up to the root. An object that has a name but is in no directory, such as a desktop named by its window station's parse procedure, is named directly below the root (`\Default`).

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Case sensitivity | Namespace comparisons are always case-insensitive (Windows' default `ObCaseInsensitive = 1`). |
| Type statistics & object lists | `OBJECT_TYPE` counts and global object lists are zeroed, so `NtQueryObject` reports no objects and no handles for a type; `OBJECT_TYPE` instances live forever once created. |
| Type indices | A type's index is its place in NK's own table, not the index Windows gives the type of that name. |
| Charges | `NtQueryObject` reports an object's charges as its type's default ones; Windows reports what the creator was charged, which is nothing for an object the kernel made. |
| Symbolic link depth | Capped at 8 hops per lookup. |

---

## Pointers

- Pure logic: `lib/object/` (`header.rs`, `tree.rs`, `handles.rs`, `descriptors.rs`)
- Kernel implementation: `kernel/object/` (`mod.rs`, `object.rs`, `handle.rs`, `directory.rs`, `event.rs`, `security.rs`)
