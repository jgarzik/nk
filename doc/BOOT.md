# Boot

How control moves from UEFI firmware through `nkload` (`boot/`) into
`nk_entry` (`kernel/main.rs`), and the handoff contract in `lib/bootinfo/`.

## Boot sequence

```text
UEFI firmware
  --> start \EFI\BOOT\BOOT{X64,AA64}.EFI (nkload)
  --> load \NK\nkkrnl.exe, drivers, SYSTEM/OVERLAY, cmdline.txt
  --> map & relocate kernel to high-half base (lib/pe)
  --> locate ACPI RSDP, SPCR, GOP, SecureBoot db/dbx, ntdll.dll volume
  --> gather winload-format BootInfo::entropy
  --> build direct map + kernel image + low-half runtime page tables
  --> ExitBootServices() -> switch page tables -> nk_entry(BootInfo*)
  --> init PCR/pool -> guarded stack -> low-half (arm64) -> System thread
```

If any loader step fails, `nkload` prints `NK-TEST boot:FAIL` and powers off
immediately so broken boots fail fast instead of hanging.

## EFI system partition layout

Built by `tools/mkesp.py`:

| Path | Role |
| --- | --- |
| `\EFI\BOOT\BOOTX64.EFI` / `BOOTAA64.EFI` | `nkload` (UEFI default removable-media path; no NVRAM boot entry needed) |
| `\NK\nkkrnl.exe` | NK kernel image (linked at a low default base so PE relocation runs every boot) |
| `\NK\drivers\*.sys` | Boot-staged drivers handed to the kernel as raw boot files |
| `\NK\SYSTEM`, `\NK\OVERLAY` | Optional Windows REGF hive and text overlay ([design/registry.md](design/registry.md)) |
| `\NK\cmdline.txt` | Optional single-line `key=value` kernel command line (max 255 ASCII bytes) |

`nkload` scans UEFI `SimpleFileSystem` volumes for `\Windows\System32\ntdll.dll`
and records the matching GPT partition GUID (or MBR signature + LBA) in
`BootInfo::system_partition` so the kernel binds `\Device\BootDevice` and
`\SystemRoot` once storage mounts.

### Flat-boot and `boot.wim` auto-detection

When `\NK\drivers` and `\NK\SYSTEM` are absent on the boot volume:

- **Flat boot (`BOOT_FLAG_FLAT`):** If `\Windows\System32\config\SYSTEM`
  exists, `nkload` reads it as the boot hive, enumerates `Start=0` drivers
  from `Select\Current`, adds `fastfat.sys` / `ntfs.sys`, and loads their
  transitive PE import closure from `\Windows\...`.
- **Installed NTFS boot bundle (`BOOT_FLAG_FLAT`):** UEFI reads FAT only, so
  `tools/win10.py` mirrors the installed `SYSTEM` hive and its `Start=0`
  closure onto the ESP under `\NK\boot\Windows\...`. `nkload` runs flat boot
  there; once storage drivers and `ntfs.sys` mount the NTFS volume,
  `\SystemRoot` binds through the `ntdll.dll`-volume fallback.
- **Untouched `boot.wim` RAM disk (`BOOT_FLAG_RAMDISK | BOOT_FLAG_FLAT |
  BOOT_FLAG_WINPE`):** If `\sources\boot.wim` and `\boot\boot.sdi` exist,
  `nkload` allocates one contiguous `EfiLoaderData` buffer for both, patches
  the `$SDI0001` `WIM` TOC size, records the physical layout in
  `BootInfo::ramdisk`, and uses `boot/logic/wim` to extract `SYSTEM` and the
  `Start=0` driver closure directly from the untouched WIM.
- **UEFI Secure Boot (`BootInfo::secure_boot`):** Before `ExitBootServices`,
  `nkload` captures `SecureBoot`, `SetupMode`, and bounded copies of `db`/`dbx`
  (256 KiB cap each) and maps them RO+NX in the direct map. When
  `SecureBoot == 1`, `nkload` fails closed if `dbx` capture failed, verifies
  `\NK\nkkrnl.exe` against `db`/`dbx` before mapping it, and ignores unsigned
  `\NK\cmdline.txt`.
- **WinPE flag:** Set when `\NK\cmdline.txt` carries `winpe=1` or `MININT`,
  or automatically in WIM RAM-disk mode.

## Boot entropy (`BootInfo::entropy`)

`cng.sys` queries `ZwQuerySystemInformation(SystemBootEntropyInformation)`
(class `0x75`) and bugchecks `0x5F` if the 10-slot winload 10.0.19041
`BOOT_ENTROPY_LDR_RESULT` is missing or malformed:

| Source | How `nkload` populates it |
| --- | --- |
| Seed file & External | Read from `\NK\SYSTEM`; absent on test hives (`STATUS_OBJECT_NAME_NOT_FOUND`) |
| TPM | `STATUS_NOT_FOUND` without TCG protocol; `STATUS_NOT_SUPPORTED` if present |
| Time | Cycle counter, frequency, firmware clock, and loader time |
| ACPI `OEM0` | Read from ACPI if present |
| Processor | `RDSEED` (128 B) or `RDRAND` (24 KiB), hashed (x86-64 only) |
| UEFI | `EFI_RNG_PROTOCOL` (32 B) if offered by firmware |

**Design decision:** `nkload` expands the SHA-512 seed digest with a block
counter instead of `winload`'s AES CTR_DRBG — unobservable to binaries. The
kernel copies the block out once to the first class-`0x75` caller and wipes
it immediately (or once boot/system drivers finish starting).

## Entry state and low-half page tables

At `nk_entry(boot_info: *const BootInfo)`:

- **CPU state:** Boot CPU only, interrupts masked, on a 64 KiB direct-mapped
  stack aligned to 128 KiB. `EFER.NXE` and `CR0.WP` are set on x86-64; EL1 on
  arm64.
- **Direct-map RO+NX:** Loader allocations are tagged `EfiLoaderData`. While
  building page tables, `nkload` splits 2 MiB direct-map blocks on demand to
  mark non-writable kernel PE sections, `BootInfo`, the UEFI memory-map
  snapshot, immutable boot modules, and Secure Boot `db`/`dbx` pages RO+NX.
  The kernel marks `BootInfo::entropy` RO+NX after wiping it.
- **Low-half identity map (UEFI runtime only):** NK never calls
  `SetVirtualAddressMap`. UEFI runtime code and data stay identity-mapped in
  the System process's low half only: x86-64 builds that minimal identity map
  in `nkload`; arm64 keeps firmware's `TTBR0`/`MAIR_EL1` until
  `arch::low_half_init` replaces `TTBR0` with NK's own 48-bit/4 KiB runtime
  table and adopts it on all APs.

## Firmware calls and power off

Every UEFI runtime call (`ResetSystem`, `GetVariable`, `GetNextVariableName`,
`SetVariable`, `QueryVariableInfo`) passes through `hal::firmware_call`,
serialized by the `FIRMWARE` lock. At `PASSIVE_LEVEL`, it attaches to
`PsInitialSystemProcess` via `KeStackAttachProcess` so rescheduling preserves
the System low-half mapping; at elevated IRQL (panic/bugcheck reset), it
switches page tables directly with interrupts masked.

## `\SystemRoot` discovery

`process::sysdll::ensure_system_root` discovers volumes via enabled PnP
`GUID_DEVINTERFACE_VOLUME` interfaces and `\Device` enumeration, preferring the
volume matching `BootInfo::system_partition` and falling back to the first
volume containing `\Windows\System32\ntdll.dll`, then links
`\Device\BootDevice` and `\SystemRoot -> \Device\BootDevice\Windows`.

## Known limits

- UEFI runtime code regions are mapped RWX because firmware runtime images
  mix code and data (arm64 relies on firmware leaving `SCTLR_EL1.WXN` clear).
- The boot stack sits above ordinary RAM until `kernel/main.rs` switches to a
  guarded kernel stack.
