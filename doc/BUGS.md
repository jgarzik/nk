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

### `SeCaptureSecurityDescriptor` hands a user-mode caller's pointer back

With `ForceCapture` false the routine returns the caller's descriptor
uncopied whatever `RequestorMode` is (`kernel/security/mod.rs`).
`SeReleaseSecurityDescriptor` then frees it for a `UserMode` requestor, as
it should, and the pool is asked to free a user address: `BAD_POOL_CALLER`
from `win32kfull`'s window-station path (`NtUserCreateWindowStation`,
reached from `SearchIndexer.exe`). A user-mode requestor's descriptor must
always be captured.

### `CACHE_MANAGER` bugcheck 0x34: a private cache map that is not its file's

Raised during the boot's service start-up. Not yet reduced to a cause.

### Access violation in `dxgkrnl.sys` after `dwm.exe` exits

After the Desktop Window Manager leaves and `Default_Monitor` is removed,
`dxgkrnl.sys` faults. `IoInvalidateDeviceState` is reported missing on the
same path.

### `dwm.exe` exits with `0xc0000602`

The first Desktop Window Manager process fails fast; winlogon starts
another.

### `LogonUI.exe` and `userinit.exe` never start

`winlogon.exe` and the Desktop Window Manager stay up and the logon
sequence goes no further.

### Services off the logon path end abnormally

`svchost.exe` instances exit with `0xc0000005` and `0xc0000409`,
`MsMpEng.exe` with `0x80000003`, `Upfc.exe` with `0x80070005`. None is
reduced to a cause.

### System calls the boot asks for and NK does not answer

`NtQuerySystemInformation` classes 134, 21, 185, 221, 158 and 113;
`NtCreatePrivateNamespace`; `NtGetContextThread`; `NtPowerInformation`
levels 12 and 16. Each returns its not-implemented status and is named in
the boot's `trace=miss` output.
