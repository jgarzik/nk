# Boot

How control moves from UEFI firmware through `nkload` (`boot/`) into `nk_entry` (`kernel/main.rs`), and the exact handoff contract defined in `lib/bootinfo/lib.rs`.

## Boot Sequence

```mermaid
sequenceDiagram
    participant FW as UEFI Firmware
    participant LDR as nkload (BOOTX64 / BOOTAA64)
    participant KRN as nkkrnl.exe (nk_entry)

    FW->>LDR: Start \EFI\BOOT\BOOT{X64,AA64}.EFI
    LDR->>LDR: Load \NK\nkkrnl.exe, \NK\drivers\*, SYSTEM, OVERLAY, cmdline.txt
    LDR->>LDR: Map & relocate kernel to fixed high-half base (lib/pe)
    LDR->>LDR: Locate ACPI RSDP, SPCR serial, GOP framebuffer, SecureBoot db/dbx, \Windows\System32\ntdll.dll
    LDR->>LDR: Gather 7-source winload-format BootInfo::entropy
    LDR->>LDR: Build direct map + kernel image + low-half runtime page tables
    LDR->>FW: ExitBootServices()
    LDR->>KRN: Switch page tables & jump to nk_entry(BootInfo*)
    KRN->>KRN: Init PCR/pool -> guarded stack -> low-half (arm64) -> System thread
```

If any loader step fails, `nkload` prints `NK-TEST boot:FAIL` and powers off immediately so broken boots fail fast instead of hanging.

## EFI System Partition Layout

Built by `tools/mkesp.py`:

| Path | Role |
| --- | --- |
| `\EFI\BOOT\BOOTX64.EFI` / `BOOTAA64.EFI` | `nkload` (UEFI default removable-media path; no NVRAM boot entry needed) |
| `\NK\nkkrnl.exe` | NK kernel image (linked at a low default base on purpose so PE relocation runs on every boot) |
| `\NK\drivers\*.sys` | Boot-staged drivers handed to the kernel as raw boot files |
| `\NK\SYSTEM`, `\NK\OVERLAY` | Optional Windows REGF hive and text overlay (`doc/design/registry.md`) |
| `\NK\cmdline.txt` | Optional single-line `key=value` kernel command line (max 255 ASCII bytes) |

`nkload` also scans UEFI `SimpleFileSystem` volumes for `\Windows\System32\ntdll.dll` and records the matching GPT partition GUID (or MBR signature + LBA) in `BootInfo::system_partition` so the kernel can bind `\Device\BootDevice` and `\SystemRoot` once storage mounts.

### Flat-Boot & Untouched `boot.wim` Auto-Detection (Windows / WinPE Volumes)

When `\NK\drivers` and `\NK\SYSTEM` are absent on the boot volume:
- **Flat boot (`BOOT_FLAG_FLAT`):** if `\Windows\System32\config\SYSTEM` exists, `nkload` reads it as `HIVE_MODULE`, enumerates `Start=0` boot-start drivers from `Select\Current` via `nk_registry::regf::Regf`, adds `fastfat.sys` / `ntfs.sys`, and loads their transitive PE import closure from `\Windows\...`.
- **Boot bundle (installed Windows on NTFS, `BOOT_FLAG_FLAT`):** UEFI reads only FAT, so an installed Windows' SYSTEM hive and boot drivers are out of the loader's reach. As with a Linux initramfs, `tools/win10.py` copies onto the EFI System Partition a `\NK\boot\Windows\...` mirror of the install's `System32\config\SYSTEM` plus its `Start=0` closure (what winload would read; the list comes from `tools/bootset` and the imports from `tools/peinfo`, the loader's own parsers). `nkload` runs the flat-boot loader below `\NK\boot`. Microsoft's storage drivers and `ntfs.sys` mount the NTFS volume. `\SystemRoot` then binds to it through the kernel's ntdll-volume fallback (below): the ESP holds no `\Windows\System32\ntdll.dll`.
- **Untouched `boot.wim` RAM-disk boot (`BOOT_FLAG_RAMDISK | BOOT_FLAG_FLAT | BOOT_FLAG_WINPE`):** if `\sources\boot.wim` and `\boot\boot.sdi` exist, `nkload` allocates one contiguous `EfiLoaderData` buffer holding `boot.sdi` + `boot.wim`, patches the `$SDI0001` `WIM` TOC size, records the physical layout in `BootInfo::ramdisk`, and uses `nk-wim` to extract `\Windows\System32\config\SYSTEM` and the `Start=0` boot-start driver closure (plus `ramdisk.sys`, `ntfs.sys`, `fltmgr.sys`, `wimfsf.sys`, `fbwf.sys`, `wimmount.sys`) directly from the untouched WIM.
- **UEFI Secure Boot verification & handoff (`BootInfo::secure_boot`, `BootInfo` v12):** `nkload` queries `EFI_GLOBAL_VARIABLE::{SecureBoot,SetupMode}` and bounded copies of `EFI_IMAGE_SECURITY_DATABASE_GUID::{db,dbx}` (capped at 256 KiB each) into `EfiLoaderData` pages before `ExitBootServices`, and maps `db`/`dbx` pages RO+NX in the direct map alongside `BootInfo` and immutable boot modules. When `SecureBoot == 1`, `nkload` fails closed if `dbx` capture failed, verifies `\NK\nkkrnl.exe` via `nk_security::ci::verify_pe_image` (`CiPolicy::UefiSecureBoot`) against UEFI `db`/`dbx` before mapping it, and ignores unsigned `\NK\cmdline.txt`.
- Sets `BOOT_FLAG_WINPE` when `\NK\cmdline.txt` carries `winpe=1` or `MININT`, or automatically in WIM RAM-disk mode.

Legacy `\NK\drivers` + `\NK\SYSTEM` + `\NK\OVERLAY` staging remains unchanged for targeted test images.

## Boot Entropy (`BootInfo::entropy`)

`cng.sys` requires a valid `BOOT_ENTROPY_LDR_RESULT` from `ZwQuerySystemInformation(SystemBootEntropyInformation)` (class `0x75`) and bugchecks `0x5F` if it is missing or malformed. `nkload` populates the exact 10-slot winload 10.0.19041 layout (`lib/bootinfo/entropy.rs`, `lib/ntabi/sysinfo.rs`):

| Slot / Source | How `nkload` Populates It |
| --- | --- |
| Seed file (`RNG\Seed`) & External (`RNG\ExternalEntropy`) | Read from `\NK\SYSTEM`; absent on test hives (`STATUS_OBJECT_NAME_NOT_FOUND`) |
| TPM | `STATUS_NOT_FOUND` without TCG protocol; `STATUS_NOT_SUPPORTED` if present (no TPM driver) |
| Time | Cycle counter, frequency, firmware clock, and loader time (always present) |
| ACPI `OEM0` | Read from ACPI if present (absent on QEMU) |
| Processor | `RDSEED` (128 B) or `RDRAND` (24 KiB), hashed (x86-64 only; absent on arm64) |
| UEFI | `EFI_RNG_PROTOCOL` (32 B) if offered by firmware |

**Design decision:** `winload` expands the SHA-512 seed digest through an AES CTR_DRBG; `nkload` expands it via SHA-512 with a block counter — an internal choice no binary can observe. The kernel copies the entropy block out once to the first class-`0x75` caller and immediately wipes it (or wipes it once boot/system drivers finish starting, `kernel/executive/entropy.rs`).

## Entry State & Low-Half Page Tables

At `nk_entry(boot_info: *const BootInfo)`:
- **CPU state:** Boot CPU only, interrupts masked, on a 64 KiB direct-mapped stack aligned to 128 KiB (`nk_bootinfo::KERNEL_STACK_SIZE`, `KERNEL_STACK_SHIFT = 16`). `EFER.NXE` and `CR0.WP` are set on x86-64; EL1 on arm64.
- **Memory map & direct-map RO+NX:** Loader allocations (kernel, tables, stack, `BootInfo`, boot files, Secure Boot `db`/`dbx` snapshots) are tagged `EfiLoaderData`. While constructing `root`, `nkload` splits 2 MiB direct-map blocks on demand to mark the direct-map aliases of all non-writable kernel PE pages (`.text`, `.rodata`, PE headers, `.pdata`), `BootInfo`, the final UEFI memory-map snapshot, all immutable `BootInfo::modules()` backing pages, and `BootInfo::secure_boot.{db,dbx}` pages RO+NX (`Prot::RO`) before entering `nk_entry` (with `BootInfo::entropy` similarly marked RO+NX by `kernel/executive/entropy.rs` once wiped).
- **Low-half identity map (UEFI runtime only):** NK **never** calls `SetVirtualAddressMap`. Instead, UEFI runtime code/data regions remain identity-mapped in the System process's low half only:
  - **x86-64:** `nkload` builds the minimal identity map (runtime regions + loader trampoline) directly, leaving page zero and ordinary RAM unmapped.
  - **arm64:** `nkload` installs only `TTBR1` and keeps firmware's `MAIR_EL1` indices (passing them in `BootInfo`). Once the kernel can allocate, `arch::low_half_init` replaces firmware's `TTBR0` with NK's own 48-bit/4 KiB table covering only UEFI runtime regions and adopts it on all APs.

## Firmware Calls & Power Off

Every UEFI runtime call (including `ResetSystem` for power-off and `GetVariable`/`SetVariable`) passes through `hal::variables::call` / `hal::firmware_call`, serialized by the `FIRMWARE` lock. At `PASSIVE_LEVEL`, it attaches the calling thread to `PsInitialSystemProcess` via `KeStackAttachProcess` so preemption or rescheduling during UEFI runtime execution preserves the System low-half identity mapping; at elevated IRQL (e.g. panic/bugcheck reset), it switches the address space directly with interrupts masked.

## `\SystemRoot` Volume Discovery

`process::sysdll::ensure_system_root` discovers volume devices dynamically via enabled PnP `GUID_DEVINTERFACE_VOLUME` interfaces and `\Device` enumeration (`HarddiskVolume*`, `Ramdisk*`), preferring the volume matching `BootInfo::system_partition` and falling back to the first volume containing `\Windows\System32\ntdll.dll`, then links `\Device\BootDevice` and `\SystemRoot -> \Device\BootDevice\Windows`.

## Known Limits

- UEFI runtime code regions are mapped RWX because firmware runtime images mix code and data (arm64 relies on firmware leaving `SCTLR_EL1.WXN` clear).
- The boot stack has ordinary RAM beneath it until `kernel/main.rs` switches to a guarded kernel stack.
