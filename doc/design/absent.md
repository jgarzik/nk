# What is absent

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## What is absent

**File systems.** Unmodified Microsoft `fastfat.sys`, `ntfs.sys`, `fs_rec.sys`,
`clfs.sys`, `fltmgr.sys`, `ramdisk.sys`, `wimmount.sys`, and NK's built-in
RAW file system (enforcing share access, volume/file information queries, and
volume FSCTLs) all load and run; `fs_rec.sys` recognizes disk volumes and
demand-loads the matching file system driver via `IRP_MN_LOAD_FILE_SYSTEM` +
`ZwLoadDriver` ([I/O](io.md), Mounting). Disk paging files (`ZwCreatePagingFile`)
and working-set swap-out/demand-fault page-in run on both FAT32 and NTFS
([Memory](memory.md)). File systems outside this set (e.g. `exfat.sys`,
`udfs.sys`, `cdfs.sys`, network redirectors) are not yet exercised.

Unavoidable buffered-I/O kernel bounce buffers (`DO_BUFFERED_IO`, `METHOD_BUFFERED`, and
information queries) scale dynamically with installed physical RAM
(`lib/io/budget.rs`, `kernel/io/irp.rs`), while `DO_DIRECT_IO` and
`METHOD_*_DIRECT` transfers bypass bounce buffers entirely using MDL-backed I/O. No sleep states, device power-down ([Power](power.md)), DWM desktop
composition (`dwm.exe`; the Phase 10 window system and interactive
console — `win32k*.sys`, `dxgkrnl.sys`, `BasicDisplay.sys`,
`winsrv.dll`, `condrv.sys`, `conhost.exe`, `fontdrvhost.exe`,
`winlogon.exe`, WinSxS ComCtl v6 — all run); the clock ticks at
a fixed rate; NK enforces security descriptors via `SeAccessCheck` on
user-mode opens and on kernel-mode opens carrying `OBJ_FORCE_ACCESS_CHECK`,
while ordinary kernel-mode opens bypass access checks as on Windows. Microsoft publishes no arm64
binaries NK may use, so its own drivers and user-mode binaries run on
x86-64 alone. NK has run on no physical machine. NK applies no errata:
it has no errata database (Windows' comes from `errata.inf`, which NK
does not read), and every rule a driver asks the errata manager about
is reported as defined and not applying, where Windows evaluates the
rules of that file; so the workarounds for the hardware it lists are
not made.

**Plug and Play** (the section of that name says what NK does). No
device installation: a driver-database record is applied when a device
is first seen. No arbiters or translators of bus drivers are asked: NK
assigns resources itself. No query-remove, eject, stop or rebalance
(surprise removal and remove-complete notifications are supported; see
[Plug and Play](pnp.md)). A filter driver
that is registered for a device or its class and has no image among
the boot files is left out of the stack, where Windows fails the
device: the reference machine registers `EhStorClass` (a KMDF driver
outside the corpus) for disks, and `volsnap` for volumes, which NK's
volume overlay leaves out of the class. `IoCreateArcName` names no disk: the
loader's table of ARC disks is empty (UEFI names none), and the answer
is Windows' for a disk not in it, `STATUS_NOT_SUPPORTED`.
`FsRtlGetVirtualDiskNestingLevel` asks the disk as Windows does; a
disk that answers as a virtual disk stops the system by name.

**Traps.** Where a binary imports a routine in territory NK lacks and
does not reach it on the paths NK runs, the export is `Traps`
(`kernel/export/list/trap_*.rs`, which
name them): the import binds, so the
binary loads, and a call stops the system with `BUGCHECK: <name>: NK
does not implement this routine`. One macro makes every such routine,
so none can return. The ledger lists them in the state `traps`, apart
from `implemented`.

**Services NK does not have.** Where Windows' own routine has an
answer for a service that is absent, off or empty, NK gives that
answer, found in the pinned kernel: no feature configuration
(`kernel/rtl/feature.rs`: every feature unconfigured, change
notifications registered and never made), no product policy
(`kernel/ex/license.rs`: every licence value unknown, each name asked
for logged), no shim engine (`kernel/ex/shim.rs`: registration fails as
when Windows' engine is not running), no errata rules
(`kernel/ex/em.rs`: Windows reads the errata manager's database from
an errata file at boot; NK reads none. `pci.sys` does not load unless
it registers as a provider and every rule it asks about is answered,
so NK's database takes its entry types and callbacks from the
providers that register them, checked as Windows checks a registration
whose GUIDs it knows, and answers every rule as Windows answers one
whose conditions do not hold: `STATUS_SUCCESS`, the state false. Each
rule asked about is logged once. Nothing calls a provider's
callbacks), no
driver verifier (`kernel/ex/absent.rs`: nothing is verified, a failure
reported to it goes nowhere), no headless terminal (the same file:
it cannot be enabled, questions are answered with zeros, output
succeeds unseen), no secure kernel (`kernel/ex/vsl.rs`:
`SkIsSecureKernel` says `STATUS_NOT_IMPLEMENTED`, the other `Sk*`
routines stop the system with 0x123 as the normal kernel's one routine
for them does, and `VslExchangeEntropy` fails with
`STATUS_DEVICE_NOT_CONNECTED`, the buffer untouched), no performance counter
sets of the kernel's own (when `pcw.sys` registers, Windows' kernel
registers its synchronization, processor, thermal, event-tracing and
file-system counter sets with it; NK registers none, `kernel/ex/pcw.rs`),
boot entropy
without a TPM and, on arm64, without the processor's generator (the
loader reports those sources as Windows' loader reports an absent or
failed one: `doc/BOOT.md`, Boot entropy),
the extended processor state limited to the legacy x87 and SSE state
(the shared data page's `XState.EnabledFeatures`, which
`RtlGetEnabledExtendedFeatures` reads), quiescent WNF notification
states (`kernel/ex/wnf.rs`: well-known or permanent states listed under
`ControlSet001\Control\Notifications` exist as empty quiescent states
that drivers such as `sleepstudyhelper.sys` can query and subscribe to,
while any unlisted state returns `STATUS_OBJECT_NAME_NOT_FOUND` as on
Windows), and a hypervisor only as far as the processor's CPUID names one
(`HviIsAnyHypervisorPresent`, `HviGetHypervisorFeatures`: arm64 says
none). A routine with many sub-functions
answers those a binary reaches and stops the system naming any other
(`kernel/po/mod.rs`, `ZwPowerInformation`).

| Territory | Imported by | Why |
| --- | --- | --- |
| What Microsoft's inbox drivers import and NK lacks (`kernel/export/list/trap_*.rs`, a list per area) | remaining unreached imports in ACPI, PCI, storage (`storport.sys`), crypto, KMDF, serial, USB/HID, and networking (`tcpip.sys`); `fastfat.sys`, `ntfs.sys`, `clfs.sys`, `ndis.sys`, `afd.sys`, `msrpc.sys`, `ramdisk.sys`, and `wimmount.sys` have zero traps | the lists drive the work: a boot that reaches one names it, and the commit that implements a routine takes its name off the list. An imported variable has no trap: it is absent until it is real |

The `*-neg-trap` scenarios call one through the address its name
resolves to and require the stop that names it.
