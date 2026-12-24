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

## WinPE

### `x86_64-winpe-flat` can stall before its network card starts

Twice in seven boots the guest went idle, every processor halted, after
`DISPLAY\Default_Monitor` started and before `E1G60` did, and the scenario
ran out of its 150 s. No hard error had been raised and nothing is typed
that early, so something in the guest waited for a wakeup that did not come.
Sixteen boots of a kernel with the size-binned pool allocator did not show
it, which may only be other timing. If it returns, `serial.times` says where
it stopped; the wait reasons of the threads of `wpeinit.exe` and the plug
and play service are the next thing to look at.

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

The `svchost.exe` of the network services (the DNS client and network location
among them) ends with `0xc0000005`, is started again and ends the same way,
six times in 90 seconds. A thread-pool callback enters a critical section that
is all zeroes: `RtlpWaitOnCriticalSection` in `ntdll.dll` writes to address
0x24. Each time the process has shortly before failed to open
`\??\WMIDataDevice`, which Windows' kernel makes and NK does not, so its start
is likely to have been given up with the callback still registered; that is not
proved. Start with the device.

Others exit with `0xc0000409`, `0xc000003a` and `0xc0000034`; `MsMpEng.exe`
with `0x80000003`, `Upfc.exe` with `0x80070005`, `MpCmdRun.exe` with
`0xc0000142`, `SearchFilterHost.exe` with `0x8007000e`, each time the
search indexer starts it. None of these is reduced to a cause.

### The user's locale can be fixed to en-US for a whole session

`user()` in `kernel/executive/locale.rs` keeps its first answer for the
session. In session 0 `smss.exe` asks before `NtInitializeRegistry` loads
the DEFAULT hive, so another locale in that hive is not seen. A failed read
is kept as en-US too, and the key read is that of the token the asking
thread impersonates. Keep only a value that was read, with the process's own
token, once the hives are loaded.

### A hard error of the default port's owner can wait for itself

`raise` in `kernel/executive/harderror.rs` sends an error of `csrss.exe` to
the port `csrss.exe` serves and waits without limit. If the serving thread
raises it, that thread and every later hard error hang. What Windows does
there was not measured.

### Hard errors and locale services stop the system without memory

`ask` in `kernel/alpc/harderror.rs` makes its wait event with
`WaiterEvent::new`, which panics when the pool is empty; so do ALPC's
synchronous sends and connects. `user_key` and `with_installed` in
`kernel/executive/locale.rs`, and `nk_executive::locale::registry_info`,
allocate the same way. They should fail with
`STATUS_INSUFFICIENT_RESOURCES`.

### A hard error's strings reach the console unescaped

`texts` in `kernel/executive/harderror.rs` prints a program's strings with
their control characters, so any program can write lines to the serial log
that look like the kernel's own, a bugcheck's among them.

### An object without references is used when `dwm.exe` ends

Seen in one of seven long boots of an installed Windows 10, 193 seconds in:
bug check 0x18 in a thread of `dwm.exe`, just after the process ended. The
stack holds the delete procedure of a composition object
(`kernel/process/win32.rs`) and `ObReferenceObjectByPointer`. The type of
the object is not known; have the bug check name it.

### System calls the boot asks for and NK does not answer

`NtQuerySystemInformation` class 134. It returns its not-implemented status
and is named in the boot's `trace=miss` output.

### The file cache's peak size and fault count are not kept

`NtQuerySystemInformation` class 21 reports the present size as the peak
and no page faults, because NK does not count either.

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

### A handle to an exclusive object can be duplicated

Windows 10 19045.2006 refuses `NtDuplicateObject` on a handle to an object
created with `OBJ_EXCLUSIVE` with `STATUS_ACCESS_DENIED`, even within the
process that made it. NK duplicates it. Duplicating into another process,
and with an exclusive handle asked for, is not measured.

### Kernel-mode waits on some handles are refused

`object::event::waitable_dispatcher` answers for the types Windows was
measured to wait on. A driver's wait on a handle to a reserve object, a
window station, a desktop or a CoreMessaging object times out on Windows,
and one on a composition object goes either way: Windows waits on
something in the object that NK's bodies do not have. NK answers
`STATUS_INVALID_HANDLE`. No handle of a program's to one carries
`SYNCHRONIZE`, so only a driver can tell. The other types NK has no body
for (WmiGuid, the Etw types, the remaining Tm types, FilterConnectionPort
and more) are refused the same way; what Windows does there is not
measured.

### The security of a file is not asked of its file system

`FILE_TYPE` has no security method, so `NtSetSecurityObject` on a file
handle succeeds and changes only the file object, and what
`NtQuerySecurityObject` answers does not come from the file; neither sends
`IRP_MJ_SET_SECURITY` or `IRP_MJ_QUERY_SECURITY`. `NtCreateFile` does not
pass on the `SecurityDescriptor` of its object attributes either
(`kernel/io/file/parse.rs`, `Extra`): a new file gets what it inherits.

### Transacted registry changes take effect at once

`NtCreateKeyTransacted` and `NtOpenKeyTransacted(Ex)` check the
transaction and then act like the calls without one: what is done through
the key is seen by everybody before the transaction is committed, and
stays when it is rolled back, although `NtRollbackRegistryTransaction` and
`NtRollbackTransaction` succeed.

### MUI information leaves out installed languages with other locale names

`NtGetMUIRegistryInfo` knows the names of the languages Windows 10 is offered
in (`lib/executive/locale.rs`) and takes any other key under
`Control\MUI\UILanguages` for no language. Windows knows every locale name:
measured on 19045, the neutral `de` (`Type` 0x111) gets a row as language
0x407, and `es-419` and `en-001` get no row but have their names in the
string table. `nkt.exe --locale` does not cover these three. The names and
their identifiers are in `locale.nls`.

### The effect of flag 8 of `NtGetMUIRegistryInfo` is partly assumed

Windows was measured to raise the generation in the information. That it also
reads the registry again, as flag 2 does, is NK's assumption
(`kernel/executive/locale.rs`).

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

Many comments say that a rule is "the pinned kernel's" or name an internal
Windows routine, and do not say whether a public symbol, a measurement or
something else is behind it; `git grep -iE "pinned kernel's|ntoskrnl!"` lists
them. Each needs its source stated, or the rule measured. Where `ntdll.dll`
exports the same routine, as it does `RtlGenerate8dot3Name`
(`lib/rtl/gen83.rs`), a program can measure it as `oracle/user/rtl.ps1` does.
