# Known bugs

Defects and proof gaps that are known and not yet fixed. A bug found while
doing other work is either fixed in that work or written here in the same
commit series; an entry is deleted by the commit that fixes it. Each entry
says what goes wrong, how it was seen, and where to start.

## IOMMU

### AMD-Vi fault records are not proved on a running unit

QEMU's `amd-iommu` refuses a transfer with no translation and an interrupt
with no remapping entry, and writes nothing to its event log. The AMD-Vi
scenarios therefore check the refusal only (`kernel/selftest/iommu.rs`);
reading the log (`Unit::drain_events` in `kernel/arch/x86_64/amdvi.rs`)
runs against an empty log, and the event decoder has host tests alone.
Closing this needs hardware or an emulator that logs.

## Installed Windows 10 boot (`x86_64-win10-ntfs`)

Seen while booting the installed image towards logon (ROADMAP phase 13).
The scenario's judge does not reach these yet.

### `userinit.exe` never starts

`dwm.exe` and `LogonUI.exe` stay up and `lsass.exe` authenticates
`Administrator`, advancing `winlogon.exe` through
`WLGeneric_Logon_ReportSuccessResult_State` into
`WLGeneric_FindDestinationSession_State`. There `lsm.dll` (in
`svchost.exe -k DcomLaunch`) calls `NtQuerySystemInformation(134)`
(`SystemPolicyInformation`), receives `STATUS_NOT_IMPLEMENTED`, and
returns `ERROR_INVALID_FUNCTION` to `winlogon.exe`, so `userinit.exe` is
never started.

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

### System calls the boot asks for and NK does not answer

`NtQuerySystemInformation` class 134. It returns its not-implemented status
and is named in the boot's `trace=miss` output.

### The file cache's peak size and fault count are not kept

`NtQuerySystemInformation` class 21 reports the present size as the peak
and no page faults, because NK does not count either.

## ALPC and LPC

What Windows does below was measured on Windows 10 19045 from user mode
with `tools/oracle.py`.

### Hard errors are not forwarded to the default hard-error port

`NtSetDefaultHardErrorPort` records the system hard-error port, but
`NtRaiseHardError` does not yet enqueue an `LPC_ERROR_EVENT` message to
that port.

## Threads

### A context's debug registers and extended state are not there

`NtSetContextThread` refuses a context whose `Dr7` enables a breakpoint, and
`NtGetContextThread` and `NtSetContextThread` refuse `CONTEXT_XSTATE`; Windows
keeps debug registers per thread and handles the extended state behind the
`CONTEXT`. Start at `write_user_context` in `kernel/arch/x86_64/user.rs`.

### Windows refuses some stack pointers in `NtSetContextThread`

In a PowerShell process Windows 10 19045 refused, with
`STATUS_INVALID_PARAMETER`, an `Rsp` outside the thread's stack; in the
natively started `nkt.exe` it accepted every value. What tells the two apart
was not found, and NK accepts every value.

### The arm64 user context is not proved in user mode

No arm64 scenario runs a user-mode program that suspends threads or reads
contexts; the arm64 side of `kernel/kcore/suspend.rs` is compiled and its
trap paths booted only.

## Executive and object manager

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
more) were not measured and are refused the same way.

### Per-LUID DOS device maps and shadow directories are not implemented

A device map of the caller's logon session is not implemented: `\??` is
`\GLOBAL??` for everybody, where Windows looks in
`\Sessions\0\DosDevices\<logon id>` first, and
`ObIsDosDeviceLocallyMapped` says no for every drive. For the same
reason `NtSetInformationSymbolicLink` refuses
`SymbolicLinkGlobalInformation` (class 1) with `STATUS_NOT_SUPPORTED`
(`SymbolicLinkAccessMask`, class 2, is implemented and enforced on
traversal).

`NtCreateDirectoryObjectEx` ignores its shadow directory, which Windows
falls through to for a name the directory lacks, and its flags.

### Object-manager exports that do less than their contract

`ObQueryObjectAuditingByHandle` reports no auditing for every handle,
NK keeping no audit-on-close flag in a handle. No Microsoft binary in a
boot scenario is known to depend on it. Start at `kernel/object/handle.rs`.

### Private namespaces: multi-error precedence not measured

Where a boundary descriptor is wrong in two ways at once (a SID twice and
two names, say), NK reports the first in the order of the items, and a
SID twice after everything else; which Windows reports was not measured.
Start at `lib/object/boundary.rs`.

### UI-language services answer for one fixed language

`NtQueryDefaultUILanguage`, `NtQueryInstallUILanguage` and
`NtFlushInstallUILanguage` answer en-US whatever the registry holds;
`NtSetDefaultUILanguage` and `NtSetDefaultLocale` accept and change
nothing; `NtGetMUIRegistryInfo` returns `STATUS_OBJECT_NAME_NOT_FOUND`
where Windows succeeds with the size of its data. No test covers
`NtFlushInstallUILanguage` refusing a caller without `SeTcbPrivilege`.

## Rules that rest on no measurement

NK's rules come from Microsoft's documentation, headers and samples, from
public symbols, or from what Windows was seen to do (`CONTRIBUTING.md`).
Those below have none of these behind them. Each needs the question put to
Windows, most by a driver of `nk-fixtures` whose transcript joins
`oracle/`; what Windows then answers replaces the rule, or proves it.

### Kernel stack expansion: the callout stacks and where a routine runs

`KeAllocateCalloutStack`, `KeAllocateCalloutStackEx` and
`KeFreeCalloutStack` are exported and undocumented. That
`KeAllocateCalloutStackEx` takes a type, a count, a reserved zero and a
place for the handle, and how large a large stack is, rests on
`netio.sys`, `ntfs.sys` and `tcpip.sys` running with what NK answers. Which
sizes make `KeExpandKernelStackAndCalloutEx` leave the current stack, and
its status at `DISPATCH_LEVEL` with no room, are NK's choices
(`kernel/kcore/expand.rs`). A driver would call it with sizes from 0 up at
each IRQL, report `IoGetStackLimits` from inside the routine, nest it until
it fails, and call the three routines with each argument varied.

### Mounting: the walk when file systems answer differently

Where one file system fails a mount request and another refuses the volume,
NK reports the last answer, and it asks every file system even after one
met a device that cannot be read (`lib/io/mount.rs`). What was measured has
all of them answering alike. A disk that cannot be read is opened slowly on
Windows (some 16 seconds of retries an open once it settles), which may mean
that the first such answer ends the walk there. Nor is it known whether
Windows reads `IoStatus.Information` of a failed mount request. A test file
system would register beside another, answer each mount request with a
status and an information value it is told, and count the requests that
reach the one behind it.

### Kernel APCs: order within a kind, and what else is not documented

That kernel APCs of one kind run in the order they were queued, that a
normal one waits until the normal one in progress has returned, that a
normal APC's kernel routine runs at `APC_LEVEL` before its normal routine,
and that an ending thread runs its kernel APCs and calls the rundown
routines of its user ones is not in Microsoft's pages (`lib/kcore/apc.rs`,
`kernel/kcore/apc.rs`). What `KeAreAllApcsDisabled` says with interrupts
off is not there either; NK answers by the documented conditions alone. A
driver would queue special and normal APCs to a thread of its own, from
inside and outside critical and guarded regions, inside a normal APC and in
a wait, log the order and the IRQL of each routine, and end the thread with
some still queued.
