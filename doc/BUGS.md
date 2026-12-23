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

### A registry value that is not found is not named in the trace

Under `trace=miss`, `NtQueryValueKey` returning
`STATUS_OBJECT_NAME_NOT_FOUND` is written without the value's name, so
the boot's most frequent miss cannot be read off the log.

### System calls the boot asks for and NK does not answer

`NtQuerySystemInformation` classes 134, 21, 185, 221, 158 and 113;
`NtGetContextThread`; `NtPowerInformation` levels 12 and 16. Each returns
its not-implemented status and is named in the boot's `trace=miss` output.

## ALPC and LPC

What Windows does below was measured on Windows 10 19045 from user mode
with `tools/oracle.py`.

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
