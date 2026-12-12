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
no logon is made, so `userinit.exe` is never created. Start with
`trace-image=logonui.exe` and `trace-image=lsass.exe`, and read the long
waits. In `winlogon.exe` the state machine has passed
`WLGeneric_DwmControl_Enter`, and a worker spends seconds in a local RPC
call whose arguments name `GPClient`.

### `PDC_WATCHDOG_TIMEOUT` (0x14F) some seven minutes into the boot

`pdc.sys` stops the system when its resiliency watchdog is not fed. The
power-dependency callbacks it registers through are routines in
`kernel/power/mod.rs` that do nothing.

### Services off the logon path end abnormally

`svchost.exe` instances exit with `0xc0000005`, `0xc0000409`,
`0xc0000034` and `0xe0464645`; `MsMpEng.exe` with `0x80000003`,
`Upfc.exe` with `0x80070005`, `MpCmdRun.exe` with `0xc0000142`. One of the
access violations is in `ntdll.dll` under the network location service's
`IntranetTerminateAuthStateCache`; the `0xe0464645` is the host of the
service registrar. None is reduced to a cause.

### A registry value that is not found is not named in the trace

Under `trace=miss`, `NtQueryValueKey` returning
`STATUS_OBJECT_NAME_NOT_FOUND` is written without the value's name, so
the boot's most frequent miss cannot be read off the log.

### System calls the boot asks for and NK does not answer

`NtQuerySystemInformation` classes 134, 21, 185, 221, 158 and 113;
`NtCreatePrivateNamespace`; `NtGetContextThread`; `NtPowerInformation`
levels 12 and 16. Each returns its not-implemented status and is named in
the boot's `trace=miss` output.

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

### Only a driver's connection request is marked as the kernel's

`LPC_KERNELMODE_MESSAGE` is set in the type of a connection request made
from kernel mode through `ZwAlpcConnectPort{,Ex}`. The messages a driver
sends afterwards are not marked, and neither are the connections NK
itself makes (`alpc::port::connect_kernel_port`) or a kernel-mode
`ZwConnectPort`. Marking every kernel-mode connection request stops the
installed Windows 10 boot just after `lsass.exe` starts; which server
takes the mark badly is not known.

### An ALPC port's wait state is not Windows'

On Windows a port made without `ALPC_PORFLG_WAITABLE_PORT` is always
signaled, and a waitable port behaves as a semaphore released once per
queued message: a satisfied wait on its handle, or a wait completion
packet firing, takes one count, and receiving takes none. NK signals
every port while a message is queued and does not record the flag.

### A wait on a completion port's handle can be satisfied by a packet another thread took

On Windows a packet that arrives while a thread is blocked removing
from the port goes to that thread, and a wait on the port's handle is
not satisfied. NK wakes both: the handle's waiter is satisfied once with
nothing queued.

### Waits on handles: what is not measured or not there

`object::event::waitable_dispatcher` answers for the types Windows was
measured to wait on. Windows also waits on debug objects, keyed events
and registry transactions, for which NK has no object type, and may wait
through the shared default object on other types whose valid access
includes `SYNCHRONIZE` (Token, Key, Session, Partition, WmiGuid and
more), which was not measured: NK refuses those with
`STATUS_INVALID_HANDLE`. No test calls `NtWaitForMultipleObjects` from
user mode with pointers it cannot read, or with an alert or a user APC
pending; the dispatcher's own tests hold the latter.

### A type's valid access mask is not consulted

Each object type carries Windows' valid access mask, and nothing in NK
reads it when a handle is made. On Windows a handle duplicated with a
right outside the mask is made without that right (a window station's
handle asked for `SYNCHRONIZE` is made and cannot be waited on:
`STATUS_ACCESS_DENIED`); what an open or a create does with such a right
is not measured.

### UI-language services answer for one fixed language

`NtQueryDefaultUILanguage`, `NtQueryInstallUILanguage` and
`NtFlushInstallUILanguage` answer en-US whatever the registry holds;
`NtSetDefaultUILanguage` and `NtSetDefaultLocale` accept and change
nothing; `NtGetMUIRegistryInfo` returns `STATUS_OBJECT_NAME_NOT_FOUND`
where Windows succeeds with the size of its data. No test covers
`NtFlushInstallUILanguage` refusing a caller without `SeTcbPrivilege`.
