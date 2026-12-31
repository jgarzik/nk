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

## Arm64

### `aarch64-soak-smp1` stalled once inside `po.setting-unregister` under QEMU TCG

Once in 264 soak boots (1 of 44 `aarch64-soak-smp1` runs; 24/24 parallel
follow-up runs and 220/220 SMP `smp2..smp8` runs passed), `aarch64-soak-smp1.14`
under QEMU 8.2.2 TCG stopped producing serial output for 100.1 s immediately
after `po.setting-callback:OK` while inside `po.setting-unregister` (which
sleeps 30 ms via `KeDelayExecutionThread` on the single CPU, entering
`idle_loop` -> `wfi`). At `120.000 s` when `tools/boot_test.py` timed out and
queried QMP `info registers -a`, the guest woke up 3 ms later (`120.003 s`),
immediately passed `po.setting-unregister:OK`, `po.coalescing:OK`, and
`po.power-action:OK`, and entered `po.fx-register` (`pofx::logged`). This
points to a missed/stalled virtual timer (`CNTV`, PPI 27) wakeup across `wfi`
under heavy QEMU TCG host load (`kernel/arch/aarch64/clock.rs`,
`kernel/arch/aarch64/switch.rs`). Keep an eye on `aarch64-soak-smp1` under
QEMU TCG; capture `-d trace:arm_gt*` if it reproduces.

## Installed Windows 10 boot (`x86_64-win10-ntfs`)

Seen while booting the installed image towards logon (ROADMAP phase 13).
The scenario's judge does not reach these yet.

### `userinit.exe` never starts

`dwm.exe` and `LogonUI.exe` stay up and `lsass.exe` authenticates
`Administrator`, advancing `winlogon.exe` through
`WLGeneric_Logon_ReportSuccessResult_State` into
`WLGeneric_FindDestinationSession_State`. There `lsm.dll` (in
`svchost.exe -k DcomLaunch`) calls `SLGetWindowsInformationDWORDWrapper` ->
`WarbirdRuntimeSLCCpp` -> `NtQuerySystemInformation(134)`
(`SystemPolicyInformation`) with a 452-540 byte Warbird-encrypted `SPCall2`
payload (`ExHandleSPCall2` in Windows' `ntoskrnl.exe`) and expects a 252-byte
Warbird-encrypted reply. Because Warbird's obfuscated cipher and embedded key
schedule are undocumented proprietary DRM inside `ntoskrnl.exe`, NK validates
the 32-byte header per Windows 10 19045.2006 and fails non-empty Warbird
payloads closed with `STATUS_NOT_IMPLEMENTED`, causing `lsm.dll` to return
`ERROR_INVALID_FUNCTION` to `winlogon.exe` so `userinit.exe` never starts.

### `PDC_WATCHDOG_TIMEOUT` (0x14F) some seven minutes into the boot

`pdc.sys` stops the system when its resiliency watchdog is not fed. During
`DriverEntry`, `pdc.sys` calls `ZwPowerInformation(PDC_INVOCATION /* 67 */)`
expecting a 20-entry kernel callback table (160 bytes) and calls slots 12, 1,
18, 13, and 15 during boot. Returning `STATUS_NOT_SUPPORTED` from
`PDC_INVOCATION` causes `pdc.sys` to jump through a null pointer (bugcheck
`0x7E`), and returning `STATUS_NOT_SUPPORTED` from the callbacks makes
`pdc.sys` fail `DriverEntry` (fatal because `pdc` has `ErrorControl = 3`), so
`kernel/power/syscalls.rs` currently supplies 20 no-op stubs. The 20-entry
table layout has no public WDK header or PDB type definition.

### Services off the logon path end abnormally

`WMIsvc.dll` (`0xc000070a`), `trkwks.dll` (`0xc000003a`/`0xc0000034`), and
`svchost.exe -k appmodel -p` (`Windows.StateRepository.dll`, `0xc0000409`) are
fixed (WMI user-mode IOCTLs, `\Security` / `\Security\TRKWKS_EVENT`, and
`Nt{Query,Set}InformationThread` classes `22`/`24`/`25`/`30`/`33`). Over a
220 s `x86_64-win10-ntfs` boot, `MsMpEng.exe`, `MpCmdRun.exe`,
`Windows.StateRepository.dll` (`svchost.exe -k appmodel -p`), and the earlier
service crashes no longer occur. The remaining non-zero exit is `Upfc.exe`
with `0x80070005` (`E_ACCESSDENIED`): verified against Windows 10 19045.2006
(`tools/oracle.py`), `Upfc.exe /launchtype boot /cv ...` also exits
`0x80070005` when launched as non-PPL `SYSTEM`, because NK does not yet
implement `PS_ATTRIBUTE_PROTECTION_LEVEL` / Protected Process Light trust
levels (`TokenProcessTrustLevel` returns a null trust-level SID).

### System calls the boot asks for and NK does not answer

`NtQuerySystemInformation` class 134 (`SystemPolicyInformation`) for
Warbird-encrypted `SPCall2` payloads (32-byte header validation matches
Windows 10 19045.2006; encrypted payloads fail closed with
`STATUS_NOT_IMPLEMENTED` — see `userinit.exe` above and `doc/design/absent.md`).

### Undocumented kernel-only contracts (driver-observed)

Several kernel-only routines and internal tables have no public WDK
documentation and are not exposed to user mode (`ntdll.dll`), so their exact
edge-case rules were inferred from inbox driver calls and public PDB type
names rather than a dedicated kernel conformance driver:

- Executive: `SystemBootEntropyInformation` (`0x75`, `cng.sys`), `ExUnblockOnAddressPushLockEx` (`mup.sys`), `IopIoRateHostTable` (`iorate.sys`), `ExpPcwExtensionHost` (`pcw.sys`), `EmProviderRegister` (`pci.sys`), `HeadlessDispatch`.
- HAL / Power: `HalConvertDeviceIdtToIrql`, `HalGetMessageRoutingInfo`, `HalGetMemoryCachingRequirements`, `HalpQueryAcpiResourceRequirements` (`acpi.sys`/`pci.sys`), `IoGetEnvironmentVariableEx` `0xDEADBEEF` attribute sentinel, `PoDirectedDrips{Set,Clear}DeviceFlags`, `ZwInitiatePowerAction` parameter validation.
- I/O / PnP / Kcore / RTL: `IOP_IRP_EXTENSION` reuse behavior, `FILE_LOCK` internal layout, `KeSweepLocalCaches` (`fvevol.sys`/`ehstortcgdrv.sys`), `\Device\DeviceApi` / `\Device\DeviceApi\Dev\Query` (`cfgmgr32.dll`/`drvstore.dll`), `IoSetDeviceInterfaceState` disable-on-unenabled (`partmgr.sys`), `RtlFindModuleForAddress`.

Where an `ntdll.dll` user-mode twin exists (`iswspace`/`iswctype`,
`RtlGenerate8dot3Name`, `RtlAddProcessTrustLabelAce`,
`RtlIsValidProcessTrustLabelSid`, `RtlDeriveCapabilitySidsFromName`,
`RtlNtStatusToDosErrorNoTeb`), behavior is measured directly against Windows 10
19045.2006 (`oracle/user/{rtl,rtl-more,security,doserror}.txt`). Closing the remaining
kernel-only gaps requires a kernel conformance driver (`oracle/README.md`).

## ALPC and LPC

What Windows does below was measured on Windows 10 19045 from user mode
with `tools/oracle.py`.

### `IoRaiseHardError` does not ask whether to retry the request

It completes the request with its error at once, where Windows raises a
hard error for it and lets the user have it retried. What Windows raises,
and in which thread, was not measured. Start at
`kernel/io/exports/irpinfo.rs`; `kernel/executive/harderror.rs` raises.

### Unhandled exceptions are not told to the exception port

A process's exception port is asked about its hard errors and told of its
threads' ends, but no `LPC_EXCEPTION` message goes to it when a thread
faults. What Windows sends, and when, was not measured.

## Threads

### A woken thread can leave before the request that woke it is finished

`x86_64-win10-ntfs` can stop while `hidusb.sys` starts, with
`ke::object::satisfy: bad wait entry`. The event of a request from
`IoBuildDeviceIoControlRequest` is on `hidusb.sys`' stack. A driver's
completion routine sets that event at `DISPATCH_LEVEL`, and NK sets it again
when `IopCompleteRequest` runs in the thread. `thread::make_ready` lets another
processor run the thread at once, so its wait can return, and the frame that
holds the event be reused, before `io::irp::finish` has queued that APC, which
then signals whatever is there now. In most boots the APC arrives after the
wait has returned but while the frame is still whole.

A thread woken at `DISPATCH_LEVEL` or above probably has to stay off every
processor until the waking one lowers its IRQL: the APC is queued by then and
runs before the wait returns. What Windows does here is to be measured first.

### Windows refuses some stack pointers in `NtSetContextThread`

In a PowerShell process Windows 10 19045 refused, with
`STATUS_INVALID_PARAMETER`, an `Rsp` outside the thread's stack; in the
natively started `nkt.exe` it accepted every value. What tells the two apart
was not found, and NK accepts every value.

## Executive and object manager

### Kernel-mode waits on some handles are refused

`object::event::waitable_dispatcher` answers for the types Windows was
measured to wait on. A driver's wait on a handle to a reserve object, a
window station, a desktop or a CoreMessaging object times out on Windows,
and one on a composition object goes either way: Windows waits on
something in the object that NK's bodies do not have. NK answers
`STATUS_INVALID_HANDLE`. No handle of a program's to one carries
`SYNCHRONIZE`, so only a driver can tell. The other types NK has no body
for (the Etw types, the remaining Tm types, FilterConnectionPort and more)
are refused the same way; what Windows does there is not measured.

### The time zone is told in one place and denied in another

`kernel/executive/timezone.rs` reads the bias at boot, and local times and
`KUSER_SHARED_DATA.TimeZoneBias` follow it, as does
`SystemTimeOfDayInformation`. `NtQuerySystemInformation` answers `SystemTimeZoneInformation` and `SystemDynamicTimeZoneInformation`
with zeros all the same (`kernel/executive/sysinfo.rs`), so a user-mode
clock shows UTC. The other values of the `TimeZoneInformation` key must be
read too, and what Windows returns for them measured. No boot scenario has
a bias: the arithmetic is unit-tested (`lib/executive/timezone.rs`), and
that each routine uses it is not.

### A string allocated for the caller is lost when its source faults

`RtlCreateUnicodeString`, `RtlDuplicateUnicodeString`,
`RtlAnsiStringToUnicodeString` and the other conversions that allocate their result (`counted_target` in
`kernel/rtl/counted.rs`) take the pool block first and then copy into it. A
driver may hand them user text inside `__try`; if a read of it raises, the
block is never freed. `seh::drop_on_unwind` cannot cover the copy as it is,
for it turns SMAP on for what it runs, which then may not read user memory.

### `sscanf_s` loses its copies when a result cannot be stored

`nk_sscanf_s` (`kernel/rtl/print.rs`) holds heap copies of the input and the
format while it writes through the caller's pointers. If such a write to
user memory raises, in a driver's `__try`, both are lost.

### An atom is added although its value cannot be stored

`RtlAddAtomToAtomTable` and `RtlAddAtomToAtomTableEx` add the atom, or a
reference to it, before they store its value. If the store to user memory
raises, the caller never learns the atom and cannot delete it, and repeated
requests fill the table. What Windows leaves behind is not measured.

### `KfLowerIrql` is exported on x86-64

Only the arm64 kernel exports it by that name. An export definition
(`kernel/export/defs/`) cannot say that it is for one architecture.

### A stored descriptor is not checked after it is copied

`ObLogSecurityDescriptor` takes the lengths of a descriptor's parts together
(`sd_length_raw` in `kernel/security/mod.rs`) and copies that many bytes in
one run (`log` in `kernel/object/security.rs`). Two things can leave the
store with a SID or an ACL that reaches past the end of its block, and an
access check that uses it reads there:

- The parts lie further apart than their lengths add up to. A valid
  self-relative descriptor may: one that holds a SACL with
  `SE_SACL_PRESENT` clear and its DACL behind it is measured without the
  SACL, and the DACL is cut off.
- Another thread writes the descriptor between the measuring and the copying.

Found by reading. The length should reach the end of the furthest part, and
the copy should be checked before it is stored. What Windows stores for a
descriptor with a gap, and what it returns for one that does not hold
together, is to be measured first.

### Transacted registry changes take effect at once

`NtCreateKeyTransacted` and `NtOpenKeyTransacted(Ex)` check the
transaction and then act like the calls without one: what is done through
the key is seen by everybody before the transaction is committed, and
stays when it is rolled back, although `NtRollbackRegistryTransaction` and
`NtRollbackTransaction` succeed.

## Memory

### A paging file never grows past its minimum size

`NtCreatePagingFile` checks the maximum size and makes the file at the
minimum, and nothing extends it later: once its slots are used, the trimmer
finds none (`pagefile::alloc_cluster` in `kernel/memory/pagefile.rs`) and
modified pages stay in memory. Windows extends the file up to the maximum.
Seen by reading: the rule that extended the slot map had no caller. Start at
`alloc_cluster`: when it finds no slot, set a larger end of file on a file
below its maximum, with no lock held, and then add the slots.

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

### Executive and run-time library

No Microsoft page and no measurement backs these; each needs a driver of
its own that makes the calls and logs the answers.

- `ExTryQueueWorkItem`: when it answers `FALSE`, and what an item already
  queued or a queue that does not exist does
  (`kernel/executive/exports/work.rs`).
- `KeUserModeCallback`: that the callback past the deepest one allowed fails
  with `STATUS_STACK_OVERFLOW`. That 31 nest is measured
  (`kernel/kcore/thread.rs`).
- `ObCreateObjectType`: that a type whose `InvalidAttributes` names an
  attribute no caller may set is refused
  (`kernel/object/exports/object.rs`).
- Range lists: how conflicts are marked and cleared, the order in which
  overlapping ranges are walked, and the order a search tries addresses in
  (`lib/rtl/range.rs`). `ntoskrnl.exe` exports the routines and `ntdll.dll`
  does not.
- WHEA: the default counts and sizes of an error source, and which of its
  states allows which call (`lib/hwerror`).
- The classes of `NtQuerySystemInformation` whose lengths `sys.length` in
  `oracle/user/nkt.txt` does not list: those of variable size, and those
  only a kernel-mode caller may ask (`kernel/executive/sysinfo.rs`), with
  what a driver is told about interrupt steering
  (`lib/executive/sysinfo_ex.rs`).
- `RtlGetNonVolatileToken`: `ntdll.dll`'s refuses ordinary memory with
  `STATUS_INVALID_PARAMETER`; NK's gives it a token
  (`kernel/rtl/exports/core.rs`).

### Memory and cache manager

- `MmCanFileBeTruncated`: its page refuses a new size equal to the file's
  size while users hold the section; `lib/memory/section.rs` allows it when
  the size is the section's own, rounded up to a page, and refuses for a
  mapped view only when a purge asks. Which statuses make a failed write
  be tried again or given up is not documented either.
- Read-ahead: what the last two reads must look like for the next one to be
  read ahead, and how much of it (`lib/cache/readahead.rs`).
- `CcUninitializeCacheMap`: when it deletes the cache map in the call and
  when it leaves that to the lazy writer (`lib/cache/uninit.rs`).

A file-system driver over a RAM disk that logs its paging reads and writes,
fails chosen ones, and logs what these routines return would measure all of
them.

### File-system run-time library

The size and fields of `EOF_LOCK` (`kernel/fsrtl/eof.rs`) and of the
0x48-byte header in front of an extra create parameter
(`kernel/fsrtl/exports/ecp.rs`) are in no header and no public symbol.
`ntfs.sys` and `clfs.sys` run with NK's; a driver that hands the routines
padded blocks and dumps what they wrote would measure them.

### Win32k callouts

The numbers of the callouts the kernel makes through the routine
`win32k.sys` registers, and their parameter blocks
(`kernel/process/win32.rs`), are in no header and no public symbol.
Microsoft's `win32k.sys` takes the numbers the
module's header lists as NK sends them, and callout 6 is measured; those of deletion, of the
composition, core messaging and activation objects, and of error reporting
are sent in no scenario. A driver that registers a routine of its own with
`PsEstablishWin32Callouts` on Windows, where no window system has, and logs
the number and the parameters of each call while a program opens, closes and
deletes such objects would measure them.

### `WmiGuid` wait signaling on event arrival

`WmiGuid` objects are waitable and idle-unsignaled on Windows 10 19045.2006
(verified via `NtWaitForSingleObject` and `NtAssociateWaitCompletionPacket`).
Whether Windows signals a `WmiGuid` handle's dispatcher object when a kernel
driver fires `IoWMIWriteEvent` for its GUID has not been measured yet; NK
currently keeps the embedded `NotificationEvent` unsignaled
(`kernel/io/wmi.rs`) and delivers events through
`IOCTL_WMI_RECEIVE_NOTIFICATIONS`. A test driver firing `IoWMIWriteEvent` on
Windows while waiting on the `WmiGuid` handle would measure this directly.

### The power service's port

`\PowerPort` exists on Windows 10 19045.2006 as an ALPC port, and an
ordinary program and an administrator's may not connect to it. The greatest
message it takes, and what the kernel answers on it, are not measured
(`kernel/power/umpo.rs`).

### Security

`nkc-se` does not ask about: `SeAccessCheckWithHint`'s extra argument
(`kernel/security/exports/access.rs`); a descriptor with no owner, a SACL, a
conditional entry or a restricted token in an access check
(`lib/security/access.rs`); a privilege check of a thread that impersonates
at a level below `SecurityImpersonation` (`lib/security/privilege.rs`); the
"protected" and "auto-inherited" bits and the
SACL when a descriptor is set (`lib/security/descriptor.rs`).

### Comments that name the pinned kernel without a source

Some kernel comments still say that a rule is "the pinned kernel"'s without
stating whether a public symbol, a measurement, or driver observation is behind
it (`git grep -i "pinned kernel" -- kernel/`). (`lib/` comments and all
`ntoskrnl!` / `pinned kernel's` references have been cleaned up, and
`ntdll.dll`-mirrored routines such as `RtlGenerate8dot3Name` are measured in
`oracle/user/`.) Each remaining kernel comment needs its source stated or the
rule measured via a kernel conformance driver.
