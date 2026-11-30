# Objects, references and handles

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Objects, references and handles

Object-manager allocations have Windows' `OBJECT_HEADER` in front:
pointer count, handle count, type. Events, threads, the System process,
tokens, drivers, devices, open files, open registry keys, directories,
symbolic links and silo contexts are such objects. An object is freed when its last
reference goes; its type may name a delete procedure that first releases
what it owns, and a close procedure that is told of every handle closed
and how many there were. A thread references itself until it has ended
and been reaped, so an unreferenced thread frees itself and a referenced
one stays a valid, signalled object.

A driver's reference returns the count it made, its release the count it
left. The tagged forms (`ObfReferenceObjectWithTag`) count on the same
count: the tag is for
[reference tracing](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/object-reference-tracing-with-tags),
which is off, as it is on Windows unless asked for. A reference taken to
an object that has none stops the system (`REFERENCE_BY_POINTER`).

Each process owns a handle table pointed to by `EPROCESS.ObjectTable`
(`ob::handle::HandleTable`); the System process's table is also the
kernel handle table, as on Windows. A handle holds a reference until
closed. A kernel handle (with Windows' `KERNEL_HANDLE` high bits) always
addresses the System/kernel table and is valid for kernel mode only
(`STATUS_INVALID_HANDLE` for user mode); a process handle (without those
bits) addresses the current process's own table (`EPROCESS.ObjectTable`).
In the System process, both names refer to the same table; in any other
process, process handles are isolated from the kernel table and from
other processes. Child processes may inherit `OBJ_INHERIT` handles from
their parent (`ob::handle::inherit_handles`), and process teardown drains
and closes every remaining handle in `EPROCESS.ObjectTable`
(`ob::handle::destroy_table`). A handle's number is predictable (the lowest free slot), so it
can be closed the instant it is in the table: it is given its reference
and its place in the object's handle count under the table's lock,
which a close takes to remove it. Each handle has the access it was
granted and its
attributes (inherit, protect from close). A handle protected from close
stays open: user mode closing it is refused
(`STATUS_HANDLE_NOT_CLOSABLE`), kernel mode closing it stops the system
(`INVALID_KERNEL_HANDLE`), as on Windows. User-mode opens and
kernel-mode opens carrying `OBJ_FORCE_ACCESS_CHECK` are checked against
the object's security descriptor via `SeAccessCheck`; normal kernel-mode
opens are granted what the opener asked for, with generic rights mapped
through each object type's Windows generic mapping. A use of a handle on
behalf of user mode is refused (`STATUS_ACCESS_DENIED`) access the handle
lacks; kernel mode is not held to it, as `ObReferenceObjectByHandle`
documents. `NtCurrentThread()` (-2) names the caller and
`NtCurrentProcess()` (-1) its process, with every access.
`ObReferenceObjectByPointer` takes a reference to an object the caller
already has, if it is of the type named (`STATUS_OBJECT_TYPE_MISMATCH`
otherwise, for either mode); with no type named it does so for kernel
mode only, as the pinned kernel decides it.

Inside the kernel a pointer reference a function takes and gives up
itself is an `ob::object::ObRef`, which gives it up when dropped, on
every path out; `into_raw` hands it on to whatever keeps it (a handle,
a driver, a watch). The handle look-ups (`ob::handle::reference`,
`reference_for`) and the namespace's (`ob::lookup`) return one.

A type is an `OBJECT_TYPE` with Windows' layout, named by its address: a
driver imports a variable holding it (`ExEventObjectType`). Its index
numbers are NK's own. An object's header names its type as Windows 10
does, by the index combined with a cookie chosen at boot and a byte of
the header's address (`nk_ob::header`). The fields of a type NK does not
keep (its counts, its lists) are zero.

A driver may make a type (`ObCreateObjectType`; `pcw.sys` makes one):
the arguments are checked as the pinned kernel checks them (a bad one
stops at a breakpoint and is then `STATUS_INVALID_PARAMETER`, a name
with a backslash `STATUS_OBJECT_NAME_INVALID`, a name already taken
`STATUS_OBJECT_NAME_COLLISION`), and the type, a copy of the caller's
initializer under the next free index, lives for ever, as on Windows.
`ObCreateObject` allocates and initializes objects of both built-in and
driver-created types (`kernel/ob/object.rs`).

### The namespace

A tree of directories holding named objects and symbolic links
(`nk_ob::tree`, under one lock; `kernel/ob/mod.rs`). The root and the
directories every Windows system has (`\Device`, `\Driver`,
`\FileSystem`, `\GLOBAL??`, `\BaseNamedObjects`, `\KernelObjects`) are
directory objects made at boot. `\??` resolves to `\GLOBAL??` (with
per-session directories under `\Sessions\<id>\BaseNamedObjects` for
Session 0, Session 1, etc.), and `\DosDevices` is a symbolic link to `\??`. A named device is an entry in the directory its name puts
it in, a symbolic link is a symbolic-link object there, a loaded
driver's object is `\Driver\<service>`, and `\Registry` is the
registry's root key.

Names compare case-insensitively whatever the caller asks, which is
Windows' default configuration, by the same upper-case table as the
registry's. A look-up follows symbolic links, at
most eight, and stops at the first object on the path, handing back the
object, referenced, and the rest of the path. A directory missing on the
way is `STATUS_OBJECT_PATH_NOT_FOUND`; a missing last name is
`STATUS_OBJECT_NAME_NOT_FOUND`.

An entry does not keep its object alive (a symbolic link's and a
directory's excepted, which nothing else holds): whoever names an
object takes the name away before giving up the reference the object
was made with.

A driver makes a directory with
[`ZwCreateDirectoryObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatedirectoryobject)
(`kernel/ob/directory.rs`), as `disk.sys` makes `\Device\HarddiskN`
for each disk. A directory is temporary or permanent, with Windows'
meaning: a temporary directory's name is taken away when the last
handle to it closes; a permanent one (`OBJ_PERMANENT`, the header's
permanent flag, which the boot directories have too) keeps its name
until
[`ZwMakeTemporaryObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmaketemporaryobject)
clears the flag, and then loses it at once if no handle is open, or
with the last handle. The name holds a reference to the directory, and
whatever is in a directory holds one too (its name information points
there), so a directory that has lost its name stays, reachable by
handle and by what is in it but by no path, until it is empty; its
old name is free at once. A directory made without a name is reached
by handle alone. NK makes directories and named events permanent by handle (`ZwCreateDirectoryObject`,
`ZwCreateEvent`): a device's or a link's name is its maker's to take away, and
`ZwMakeTemporaryObject` on a handle to such a named object stops the
system by name.

A named object carries Windows' `OBJECT_HEADER_NAME_INFO` in front of
its header, as the header's `InfoMask` says: its directory and its name
there, both emptied when the object loses its name. Name information,
header, body and the name's characters are one pool block. Directory and
symbolic-link bodies have Windows' sizes: a link's holds its target and
creation time; a directory's is zero, the entries being in NK's tree.

What is done with the rest of a path is the business of the type the
look-up ended at, after the namespace's lock is dropped, through the
unified `ob::open_by_name` path and `OBJECT_TYPE_INITIALIZER` procedures:
`DEVICE_TYPE` (`io::file::parse_device`, `io::device::security_procedure`),
`FILE_TYPE` (`io::file::parse_file`), and `KEY_TYPE` (`cm::parse_key`).
Handle open and close honor `OpenProcedure`, `CloseProcedure`, and
`OkayToCloseProcedure`. Generic mappings match Windows for all kernel
types (`Event`, `Thread`, `Device`, `Key`, `Process`, `Token`,
`Directory`, `SymbolicLink`, `File`, `Section`). User-mode opens (and
kernel-mode opens with `OBJ_FORCE_ACCESS_CHECK`) check access via
`ob::check_access` (`SeAccessCheck`).
