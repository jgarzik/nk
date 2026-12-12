# Known bugs

Defects and proof gaps that are known and not yet fixed. A bug found while
doing other work is either fixed in that work or written here in the same
commit series; an entry is deleted by the commit that fixes it. Each entry
says what goes wrong, how it was seen, and where to start.

## Boot tests

### `x86_64-winpe-wim` sometimes boots too slowly for its timeout

The scenario waits up to 150 s (`BOOT_TEST_TIMEOUT` raises it) for
`E1G6032E.sys` to start. Alone on an idle host the NIC starts well inside
that. One boot in a batch gate, with no other guest running, was still
loading services when the timeout fired: its serial log shows ordinary
progress at less than half the usual pace, no bugcheck, and the boot CPU
halted when the harness sampled it. Later boots of the same kernel passed
at the usual pace.

Not known: whether the guest waits on something that only a timeout ends
(a lost interrupt or wakeup), or the host was slow. The harness records no
time per serial line, which is what would tell the two apart.

Start: `tools/boot_test.py` (`run_winpe_wim_scenario`), repeat the scenario with
`KEEP=1` and compare `target/qemu/x86_64-winpe-wim/serial.log` of a slow
boot with a fast one.

### `x86_64-clfs-ktm` fails when a deleted transaction manager's log is reopened at once

The self-test (`fat.clfs_ktm` in `kernel/selftest/fat.rs`) closes a
transaction manager whose commit failed on a dismounted volume and at once
creates another on the same log. About one boot in three fails there when a
dozen copies of the scenario boot together, and now and then one fails in
a gate: `ZwCreateTransactionManager` returns `0xC01A002B`
(`STATUS_LOG_STATE_INVALID`) from `clfs.sys`. Creating it again 50 ms later
succeeds.

The first manager's log is still open. Its `ClfsLog` is closed when the
`TransactionManager` object is deleted (`tm_deleted` in
`kernel/transaction/mod.rs`), and that deletion can run later, on the
object manager's deferred-delete worker (`delete_deferred` in
`kernel/object/object.rs`), when the last reference goes somewhere that
cannot delete in place. Until it runs, `clfs.sys` still has the log, in the
state the failed write left it.

Not settled: whether Windows closes the log before the handle close
returns (then NK must too, and a driver or service could see this), or
whether the self-test assumes more than Windows gives. Find which
reference is dropped late, and check the pinned kernel's behaviour.

Reproduce: boot twelve at once,
`for i in $(seq 12); do tools/boot_test.py x86_64-clfs-ktm --instance $i & done; wait`.

## IOMMU

### AMD-Vi fault records are not proved on a running unit

QEMU's `amd-iommu` refuses a transfer with no translation and an interrupt
with no remapping entry, and writes nothing to its event log. The AMD-Vi
scenarios therefore check the refusal only (`kernel/selftest/iommu.rs`);
reading the log (`Unit::drain_events` in `kernel/arch/x86_64/amdvi.rs`)
runs against an empty log, and the event decoder has host tests alone.
Closing this needs hardware or an emulator that logs.

### AMD-Vi leaves interrupts unremapped beside an APIC id of 255 or more

NK writes the 32-bit interrupt table entry, whose destination is 8 bits.
On a machine with a larger APIC id the backend remaps DMA and leaves
interrupts as they are. The 128-bit entry format (the specification's
guest virtual APIC mode fields and `XTSup`) is what lifts this.

### AMD-Vi: a second device behind an alias cannot get a DMA adapter

Devices whose requests arrive under one source (an `IVHD` alias entry, as
for functions behind a PCIe-to-PCI bridge) share a device table entry and
so must share a domain. `acquire_default_domain` (`kernel/hal/iommu.rs`)
makes a new domain for every device, and the backend's `attach_bdf` refuses
to put a source in two domains: the first device works, and
`IoGetDmaAdapter` fails for each later one, whose driver then cannot start.
The coordinator should give devices with the same `input_mapping_id` the
same default domain. QEMU's `IVRS` has no alias entry, so a scenario for
this needs a topology that produces one.

### No test stalls an IOMMU

All three backends stop the machine when a running unit has not completed
an invalidation after a second, and abandon the IOMMU when it stalls while
starting. No
scenario exercises either path: QEMU's units always answer and NK has no
fault injection for device registers.

## Installed Windows 10 boot (`x86_64-win10-ntfs`)

Seen while booting the installed image towards logon (ROADMAP phase 13).
The scenario's judge does not reach these yet.

### `CACHE_MANAGER` bugcheck 0x34: a private cache map that is not its file's

Raised during the boot's service start-up. Not yet reduced to a cause.

### Access violation in `dxgkrnl.sys` after `dwm.exe` exits

After the Desktop Window Manager leaves and `Default_Monitor` is removed,
`dxgkrnl.sys` faults. `IoInvalidateDeviceState` is reported missing on the
same path. When `dwm.exe` exits again and again the fault is a bugcheck
0x7E at `dxgkrnl.sys+0x2fea39`, reached from `cdd.dll`'s
`PresentWorkerThread`.

### `dwm.exe` exits with `0xc0000602`

The first Desktop Window Manager process fails fast; winlogon starts
another.

### `userinit.exe` never starts

`LogonUI.exe` starts and stays up, and the logon sequence goes no further:
no logon is made, so `userinit.exe` is never created. `winlogon.exe` is in
`WLGeneric_DwmControl_Enter`, behind a lock held by its thread that waits
in `WaitForInputIdle` for `dwm.exe`. `dwm.exe` never goes idle: its main
thread and threads of `csrss.exe` and `winlogon.exe` wait for win32k's
user lock, which a thread of `dwm.exe` owns and does not give up
(`trace=lock`). That thread is in `ISM.dll`'s
`OneCoreUAPInputHost::Initialize`; the last it did in user mode was
return from a user-mode callback (`NtCallbackReturn`), so it is inside
the win32k call that made the callback. What it waits for there is not
known: start with the kernel side of that call.

### `PDC_WATCHDOG_TIMEOUT` (0x14F) some seven minutes into the boot

`pdc.sys` stops the system when its resiliency watchdog is not fed. The
power-dependency callbacks it registers through are routines in
`kernel/power/mod.rs` that do nothing.

### Services off the logon path end abnormally

`svchost.exe` instances exit with `0xc0000005`, `0xc0000409` and
`0xc0000034`; `MsMpEng.exe` with `0x80000003`, `Upfc.exe` with
`0x80070005`, `MpCmdRun.exe` with `0xc0000142`. One of the access
violations is in `ntdll.dll` under the network location service's
`IntranetTerminateAuthStateCache`. None is reduced to a cause.

### A registry value that is not found is not named in the trace

Under `trace=miss`, `NtQueryValueKey` returning
`STATUS_OBJECT_NAME_NOT_FOUND` is written without the value's name, so
the boot's most frequent miss cannot be read off the log.

### System calls the boot asks for and NK does not answer

`NtQuerySystemInformation` classes 134, 21, 185, 221, 158 and 113;
`NtGetContextThread`; `NtPowerInformation` levels 12 and 16. Each returns its not-implemented status and is named in
the boot's `trace=miss` output.

## Cache manager

### `CcAsyncCopyRead` completes on the caller's thread

NK's `CcAsyncCopyRead` (`kernel/cache/copy.rs`) reads, calls the file
system's completion routine on the calling thread and returns TRUE. On
Windows the routine runs later, on a worker. Whether `ntfs.sys` holds
anything across the call that its routine takes or frees has not been
checked; if it does, the inline call deadlocks or uses freed context.

## ALPC and LPC

What Windows does below was measured on Windows 10 19045 from user mode
with `tools/oracle.py`. NK's ALPC self-tests (`kernel/selftest/alpc.rs`)
call the services with kernel previous mode, so no test here checks an
access right or a user-mode buffer.

### What a send is, and who owns the message, is decided by guesses

`send_wait_receive_core` (`kernel/alpc/msg.rs`) decides what a send is
from `is_sync`, `is_async_req`, `is_release_delivered` and
`explicit_reply`, which read the flags, the receive buffer, the context
attribute and the `Type` and `CallbackId` the sender wrote. Windows
decides by two things only. A send with a `MessageId` continues a message
its caller received: with `ALPC_MSGFLG_RELEASE_MESSAGE` it is the reply
(`LPC_REPLY`, 0x0002, to a waiting thread or to the requester's queue)
and the message is done; without it the other side receives it typed
0x2001 and owns it, and the first side's later release fails with
`STATUS_ACCESS_DENIED`. An id that names nothing its caller holds fails
with `STATUS_INVALID_MESSAGE` (0xC0000702), a datagram's id included; an
id of a connection request already accepted, or of a message held by
another port, with `STATUS_ACCESS_DENIED`; one that was cancelled, or
whose requester stopped waiting or closed, with
`STATUS_REQUEST_CANCELED` (0xC0000703). A send without an id is a
datagram (0x0003) with the release flag and a request otherwise: every
send without the flag is a request its receiver has to release, where NK
makes a datagram of one that neither waits nor looks like it wants an
answer. The `CallbackId` a sender writes is ignored: the kernel assigns
it, and a reply carries the request's.

A request is typed 0x2001 and a connection request 0x200a on a port made
by `NtAlpcCreatePort`, and 0x0001 and 0x000a on one made by
`NtCreatePort`. NK does not record how a port was made: it delivers
0x000a, and sets `LPC_CONTINUATION_REQUIRED` (0x2000) on a request only
when the sender wrote it (`nk_alpc::user_message_type`). A reply carries
the bits 0x4F00 its sender wrote on Windows and none in NK.

That a user-mode sender's `Type` is replaced is tested on the host only:
the self-tests send with kernel previous mode, whose `Type` is kept, and
their handles cannot be used by a user-mode requestor.

A send through a server's communication port needs
`ALPC_PORFLG_ALLOW_LPC_REQUESTS` (0x20000) in the attributes the client
connected with, else `STATUS_LPC_REQUESTS_NOT_ALLOWED` (0xC0000707); the
client's release of such a request arrives at the server's connection
port. Windows writes nothing back to the header of an asynchronous send;
it fills the send's context attribute, when there is one, with the port
context, message id and callback id. NK writes the message id into the
header and nothing into the attribute.

### A receive on a disconnected or closing port does not do what Windows does

On a disconnected port Windows waits as on any other plain port (a time
limit ends it with `STATUS_TIMEOUT`); NK returns
`STATUS_PORT_DISCONNECTED` once the queue is empty
(`Engine::try_receive`). A thread blocked in a receive when the port's
last handle closes returns `STATUS_PORT_CLOSED` (0xC0000700) on Windows;
NK's code reads as returning `STATUS_PORT_DISCONNECTED`, and no test
closes a port under a receive. NK also posts a completion
packet when a port with a completion port is disconnected with
asynchronous requests pending, without queueing a message; Windows was
not seen to post a packet without a message. A receive through a
server's communication port whose connection port has the completion
port waits when nothing is queued; Windows is not measured for it.

### `NtAlpcDisconnectPort` does at once what Windows leaves to the last close

On Windows the service only marks the port: sends through it fail with
`STATUS_PORT_DISCONNECTED`, a second call does too, pending connections
and requests keep waiting, and a server learns nothing of a client that
disconnected until the client's handle closes. NK fails the pending
requests and queues `LPC_PORT_CLOSED` at the call, and returns success
for a second call.

### The notices a port receives are not Windows'

`LPC_PORT_CLOSED` on Windows carries eight data bytes, the creation time
of the client's process, a zero `ClientId` and the communication port's
context; NK sends it with no data. When a client closes, or a
synchronous requester's time runs out, with a request the server has not
received, Windows turns the queued request into `LPC_CANCELED` (0x000c);
NK removes it. `NtRegisterThreadTerminatePort` succeeds and nothing is
sent when the thread ends (`notify_thread_terminated`); Windows queues
`LPC_CLIENT_DIED` (0x0006), with the thread's creation time as its eight
data bytes, to the server of the registered port. A server that closes
its communication port first hears nothing when the client closes.

### An asynchronous connection is answered through the wrong door

On Windows a client that connected without `ALPC_MSGFLG_SYNC_REQUEST`
finds `LPC_CONNECTION_REPLY` (0x000b) in its queue when the server
accepts; before the answer a send fails with
`STATUS_LPC_REQUESTS_NOT_ALLOWED`; after a refusal both a receive and a
send fail with `STATUS_PORT_CONNECTION_REFUSED` and nothing is queued. NK
queues `LPC_PORT_CLOSED` for a refusal (`accept_connect_slot`). A
synchronous connection whose time ran out is refused acceptance with
`STATUS_REPLY_MESSAGE_MISMATCH` on Windows.

### `NtAlpcCancelMessage` reports and delivers less than Windows

Windows returns `STATUS_PENDING` when a receiver cancels a request it
holds, queues `LPC_CANCELED` to the requester, and fails a second cancel
and a reply with `STATUS_REQUEST_CANCELED`; a zero id fails with
`STATUS_MESSAGE_NOT_FOUND` and an unknown one with
`STATUS_INVALID_MESSAGE`. NK removes the message and returns success or
`STATUS_NOT_FOUND`.

### Set-information classes succeed without doing anything

`NtAlpcSetInformation` classes 0, 1, 6, 8, 10 and 11 return success in
NK and do nothing. On Windows class 1 sets the port's attributes (length
72), class 6 registers a completion list, and 0, 8, 10 and 11 fail with
`STATUS_INVALID_PARAMETER` for the buffers tried. Class 5 with sixteen
zero bytes and class 7 with no buffer succeed on Windows and are refused
by NK. Which of these the boot's binaries call is not known; class 6
cannot be honoured without completion lists.

### `NtAlpcQueryInformation` answers a class Windows does not have and misses one it has

Class 11 returns the port's largest message in NK; Windows fails it with
`STATUS_INVALID_PARAMETER`. Class 12 on Windows returns eight bytes, a
session id and a process id (the server's, it is believed: client and
server were one process when measured); NK refuses it. Windows reports
`Flags` 0x20000 for every connection port and a client's attributes for
its port. Class 4 was only measured with a zeroed buffer, which Windows
refuses.

### What a receiver learns about a message's sender

Windows marks the token attribute valid on a received request and fills
it (token, authentication and modified ids); NK never writes it.
`NtAlpcQueryInformationMessage` class 1 returns the constant 1 instead
of the token's modified id, and a message that is not there fails with
`STATUS_INVALID_PARAMETER` where Windows says `STATUS_INVALID_MESSAGE`,
or `STATUS_ACCESS_DENIED` for one another port holds.
`NtAlpcImpersonateClientOfPort` succeeds on Windows only when the
server's connection port was made with `ALPC_PORFLG_ALLOW_IMPERSONATION`;
NK does not look. `NtAlpcOpenSenderProcess` and `NtAlpcOpenSenderThread`
ignore their object attributes.

### Ids that name nothing are deleted successfully

`NtAlpcDeleteResourceReserve` and `NtAlpcDeleteSecurityContext` return
success for an id the port does not have; Windows returns
`STATUS_INVALID_HANDLE` (and `STATUS_INVALID_PARAMETER` for a reserve id
that never was one), as it does for `NtAlpcRevokeSecurityContext` and
`NtAlpcDeletePortSection`, where NK says `STATUS_NOT_FOUND`.
`NtAlpcDeleteSectionView` of a null or unknown base fails with
`STATUS_INVALID_ADDRESS` on Windows and succeeds for null in NK.

### Port attributes and message lengths are checked less than on Windows

Windows refuses a port whose `MaxMessageLength` is under 0x28 or over
0xFFFF, or whose flags have unknown bits, and a message whose
`TotalLength` is not `DataLength` plus the header, each with
`STATUS_INVALID_PARAMETER`. NK takes a zero length as the largest and
does not compare the two lengths. Of a port's attributes NK uses the
flags, the largest message and the impersonation level; the flags
argument of the accept, disconnect, section, reserve and security
context services is ignored.

### Legacy LPC is thinner than the services' names

`NtRequestPort`, `NtReplyWaitReplyPort`, `NtImpersonateClientOfPort`,
`NtQueryInformationPort` and `NtQueryPortInformationProcess` are not
implemented.
`NtConnectPort` returns `STATUS_PORT_DISCONNECTED` when the server closes
its port with the connection unanswered, where Windows returns
`STATUS_PORT_CONNECTION_REFUSED`. `NtCompleteConnectPort` does nothing,
the views of `NtConnectPort` and `NtAcceptConnectPort` are ignored, and
the port `NtSetDefaultHardErrorPort` names is never sent a hard error.

### Which servers meet a client's requirements is measured for one kind of server

`alpc::server_meets` follows Windows for a server that is an ordinary
process at high integrity, asked from user mode. What Windows decides
for a server in an AppContainer, or at low integrity, and for a
connection a driver makes, is not measured; NK applies its ordinary
access check, AppContainer and integrity rules included. It is not
checked that the `ZwAlpcConnectPortEx` calls of the installed boot's
drivers succeed: a boot with `trace=miss` names the port, the server and
the entries required of any that fails with
`STATUS_SERVER_SID_MISMATCH`. The self-test `alpc.connect.requirements`
judges descriptors against a token; no test makes the connection.

### Only a driver's connection request is marked as the kernel's

`LPC_KERNELMODE_MESSAGE` is set in the type of a connection request made
from kernel mode through `ZwAlpcConnectPort{,Ex}`. The messages a driver
sends afterwards are not marked, and neither are the connections NK
itself makes (`alpc::port::connect_kernel_port`) or a kernel-mode
`ZwConnectPort`. Marking every kernel-mode connection request stops the
installed Windows 10 boot just after `lsass.exe` starts; which server
takes the mark badly is not known.

## Executive and object manager

### A non-error status carried as an error becomes `STATUS_UNSUCCESSFUL`

`From<NTSTATUS> for NtError` (`lib/ntabi/status.rs`) turns any status
that is not negative into `STATUS_UNSUCCESSFUL`. A routine that returns
`Err(status)` with `STATUS_TIMEOUT`, `STATUS_ALERTED` or `STATUS_USER_APC`
therefore reports a failure where Windows reports how the wait ended. The
wait for a synchronous file object's lock in `kernel/io/file/mod.rs`
does; other sites have not been looked for. `NtSuccess::from_status` is
the conversion that keeps the two apart.

### Kernel-mode callers of system-information classes NK stops on

A driver that calls `ZwQuerySystemInformation` with class 8, 28, 56, 75,
89, 93, 119 or 151, or `ZwSetSystemInformation` with class 24, 75, 94 or
107, stops the system: those classes are answered for user mode only.
Found by classifying the pinned drivers' calls; no driver in a scenario
makes one yet.

### Exports whose argument count may not be Windows'

A scan of how the pinned kernel reads its parameters disagrees with NK's
declared count for `ExInitializeFastResource`, `FsRtlHeatLogIo`,
`IoBoostThreadIo`, `IoCheckRedirectionTrustLevel`,
`KeStartDynamicProcessor`, `SeGetLinkedToken`,
`SeOpenObjectAuditAlarmForNonObObject`,
`HvlUnregisterInterruptCallback`, `TtmNotifyDeviceArrival` and
`TtmNotifyDeviceInput`. None is confirmed against a caller. A wrong count
shifts every later argument, as it did for `ObWaitForMultipleObjects`.

### A wait on a completion port's handle can be satisfied by a packet another thread took

On Windows a packet that arrives while a thread is blocked removing
from the port goes to that thread, and a wait on the port's handle is
not satisfied. NK wakes both: the handle's waiter is satisfied once with
nothing queued.

### Waits on handles: what is not measured or not there

`object::event::waitable_dispatcher` answers for the types Windows was
measured to wait on. Windows also waits on debug objects, keyed events
and registry transactions, for which NK has no object type. A handle to
a directory, a symbolic link, a reserve object or a session can never
carry `SYNCHRONIZE` on Windows (the type's valid access lacks it, or no
caller is granted it), so what a wait on one would do cannot be seen
from user mode; NK answers a kernel-mode wait on one with
`STATUS_INVALID_HANDLE`. The other types whose valid access includes
`SYNCHRONIZE` (WmiGuid, the Etw and Tm types, FilterConnectionPort and
more) were not measured and are refused the same way. No test calls
`NtWaitForMultipleObjects` from user mode with pointers it cannot read,
or with an alert or a user APC pending; the dispatcher's own tests hold
the latter.

### `NtDuplicateObject` answers differently from Windows

Measured on Windows 10 from user mode (`tools/oracle.py run`) and read
against `object::directory::duplicate_object_in`; no NK test holds any
of these:

- `HandleAttributes`: Windows protects the duplicate from close for
  `OBJ_PROTECT_CLOSE` (1) and refuses `OBJ_EXCLUSIVE` (`0x20`) with
  `STATUS_INVALID_PARAMETER`. NK acts on `OBJ_INHERIT` alone.
- `DUPLICATE_CLOSE_SOURCE`: Windows closes the source handle even when
  the duplicate is refused. NK closes it only after a duplicate is
  made.
- No target process and no `DUPLICATE_CLOSE_SOURCE`: Windows
  `STATUS_INVALID_PARAMETER`, NK `STATUS_SUCCESS`.
- `MAXIMUM_ALLOWED` as the access: Windows grants the duplicate no
  access at all. NK grants what the source has, and for a user-mode
  caller what the object's descriptor allows besides.
- More access than the source has: Windows grants it when the object
  has no security descriptor (an unnamed event, a section, a job, a
  process) and refuses it for a file and for a registry key whatever
  their descriptors say. NK refuses it for an object with no
  descriptor, which `user.hardening` and `review` hold it to as its own
  decision, and judges a key by its descriptor.
- Access bits `0x00E00000`: Windows `STATUS_ACCESS_DENIED`; NK's
  answer is not tested.

Start at `duplicate_object_in`; the first three are plain changes, the
access rules need a decision on the tests that hold NK's own.

### Symbolic link services refuse what Windows takes

Measured the same way, against
`object::directory::create_symbolic_link_object` and
`query_symbolic_link_object`:

- No object attributes: Windows `STATUS_ACCESS_VIOLATION`, NK
  `STATUS_INVALID_PARAMETER`.
- A link with no name, and a target of no characters whose
  `MaximumLength` is not zero: Windows makes both, NK answers
  `STATUS_OBJECT_NAME_INVALID`. Windows judges the target by its
  counts (`Length` even and no more than `MaximumLength`, a buffer
  that is there: `STATUS_INVALID_PARAMETER` otherwise).
- `OBJ_OPENIF` on a link that exists: Windows `STATUS_SUCCESS`, NK
  `STATUS_OBJECT_NAME_EXISTS`.
- A query's lengths: Windows keeps the target's `MaximumLength` bytes,
  asks for a buffer that long (`STATUS_BUFFER_TOO_SMALL` and that
  length returned otherwise) and returns it on success. NK counts the
  target's characters and a terminator.
- An open through a link whose target is not a full path: Windows
  `STATUS_OBJECT_NAME_INVALID`, NK `STATUS_OBJECT_NAME_NOT_FOUND`.

`NtSetInformationSymbolicLink` is not there. A device map of the
caller's logon session is not either: `\??` is `\GLOBAL??` for
everybody, where Windows looks in
`\Sessions\0\DosDevices\<logon id>` first, and
`ObIsDosDeviceLocallyMapped` says no for every drive.

### Object attributes: checks Windows makes and NK does not

Measured the same way. Each type's `InvalidAttributes` is recorded and
reported, and no create or open consults it: Windows refuses an
attribute its type forbids with `STATUS_INVALID_PARAMETER`. No test
holds NK to Windows' answer for `OBJ_INHERIT` with `OBJ_EXCLUSIVE`
(`STATUS_INVALID_PARAMETER`), for an open by name that asks for no
access (`STATUS_ACCESS_DENIED`), or for access bits `0x00E00000`
(`STATUS_ACCESS_DENIED`). `NtQueryDirectoryObject` on Windows refuses a
buffer it cannot write before it looks at the handle
(`STATUS_ACCESS_VIOLATION` for a bad buffer and a bad handle); NK
probes a pointer when it writes through it, and names the handle first.

Directories: `OBJ_EXCLUSIVE` is `STATUS_NOT_IMPLEMENTED` where Windows
makes an exclusive directory; `NtCreateDirectoryObjectEx` ignores its
shadow directory, which Windows falls through to for a name the
directory lacks, and its flags; `NtQueryDirectoryObject` answers
`STATUS_BUFFER_TOO_SMALL` for a buffer too small for one entry when
asked for many, where Windows answers `STATUS_MORE_ENTRIES` with no
entry; names are compared without regard to case whatever
`OBJ_CASE_INSENSITIVE` says. An exclusive object opens a second time in
its owner's process without `OBJ_EXCLUSIVE`
(`object::object::check_exclusive`), which Windows refuses.

Start at `syscall::capture` (`capture_oa`) for the attributes and
`object::directory` for the directory services.

### Two object types answer for four

NK has one timer type, named `IRTimer`, and one reserve type, named
`UserApcReserve`. Windows makes a `Timer` for `NtCreateTimer` and an
`IoCompletionReserve` for `NtAllocateReserveObject(1)`, each with its
own index and pool charge; on NK `NtQueryObject` names the other type
for those handles. Start at `object::object::TIMER_TYPE`,
`RESERVE_OBJECT_TYPE` and `executive::tp::create_timer`.

### Object-manager exports that do less than their contract

`ObQueryObjectAuditingByHandle` reports no auditing for every handle,
NK keeping no audit-on-close flag in a handle. `ObFindHandleForObject`
does not read its `HandleInformation`, by which Windows finds only a
handle of that access and those attributes. No Microsoft binary in a
boot scenario is known to depend on either. Start at
`kernel/object/handle.rs`.

### `NtSetInformationObject`'s session classes change nothing

`ObjectSessionInformation` (5) and `ObjectSessionObjectInformation` (6)
check the caller's `SeTcbPrivilege` and that the handle names a
directory, and then do nothing: NK keeps nothing per session in a
directory. Windows refuses class 6 a second time on the same directory
with `STATUS_ACCESS_DENIED`; NK succeeds again. No test makes the call
from user mode, so the privilege check and `STATUS_ACCESS_VIOLATION`
for a flags buffer that is not there are untested. Start at
`object::directory::set_information_object`.

### Private namespaces: what is not Windows' or not tested

`NtCreatePrivateNamespace` refuses `OBJ_EXCLUSIVE` with
`STATUS_NOT_IMPLEMENTED` where Windows makes the directory exclusive to
the caller's process (`NtCreateDirectoryObject` does the same). A
boundary descriptor's flags are not acted on: Windows refuses flags 2
with `STATUS_ACCESS_VIOLATION`, for a reason not found, and NK makes
the namespace. Where a descriptor is wrong in two ways at once (a SID
twice and two names, say), NK reports the first in the order of the
items, and a SID twice after everything else; which Windows reports
was not measured. `ob.private-namespace`
calls the services from kernel mode and `user.hardening` creates from
user mode, so nothing tests that a user-mode caller needs `DELETE` on
the handle it deletes by. Start at `kernel/object/private.rs`.

### UI-language services answer for one fixed language

`NtQueryDefaultUILanguage`, `NtQueryInstallUILanguage` and
`NtFlushInstallUILanguage` answer en-US whatever the registry holds;
`NtSetDefaultUILanguage` and `NtSetDefaultLocale` accept and change
nothing; `NtGetMUIRegistryInfo` returns `STATUS_OBJECT_NAME_NOT_FOUND`
where Windows succeeds with the size of its data. No test covers
`NtFlushInstallUILanguage` refusing a caller without `SeTcbPrivilege`.
