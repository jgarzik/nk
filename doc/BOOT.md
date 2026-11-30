# Boot

How control gets from firmware to the kernel, and what the kernel can
assume when it starts. The handoff structure is defined, with comments,
in `lib/bootinfo/lib.rs`.

## The EFI system partition

```
\EFI\BOOT\BOOTX64.EFI     nkload on x86-64 (BOOTAA64.EFI on arm64)
\NK\nkkrnl.exe            the kernel
\NK\drivers\*.sys         boot drivers
\NK\SYSTEM                optional: the SYSTEM registry hive
\NK\OVERLAY               optional: keys and values to lay over the hive
\NK\cmdline.txt           optional: the kernel command line
```

`tools/mkesp.py` builds it. Firmware starts the `\EFI\BOOT` file because
it is the default path for a volume with no boot entry.

## What nkload does

1. Reads the kernel, every file in `\NK\drivers` and the hive
   `\NK\SYSTEM` (if there is one) into memory. The hive is handed to
   the kernel as one more boot file, called `SYSTEM`, unread: the kernel
   checks it and builds the registry from it (`doc/design/registry.md`). Without the file the registry starts from the kernel's
   built-in keys. The registry overlay `\NK\OVERLAY`, a text file, is
   handed over the same way, as the boot file `OVERLAY`. Also the command line if there is one: a single line of `key=value` words
   (`doc/TESTING.md` lists them), at most 255 ASCII characters.
2. Maps the kernel image with `lib/pe` and relocates it to its fixed
   virtual base. The kernel links at a low default base on purpose, so the
   relocation path runs on every boot.
3. Finds the serial console (ACPI SPCR table; a per-architecture default
   if there is none), the ACPI RSDP, and the UEFI Graphics Output
   Protocol (GOP) linear framebuffer (`BootInfo::framebuffer`).
4. Scans UEFI `SimpleFileSystem` volumes for `\Windows\System32\ntdll.dll`;
   when found, records its GPT partition GUID or MBR signature and LBA in
   `BootInfo::system_partition` so the kernel can bind `\Device\BootDevice`
   and `\SystemRoot`.
5. Gathers boot entropy (below).
6. Builds page tables.
7. Calls `ExitBootServices`, then switches tables and jumps.

If anything fails, nkload prints an `NK-TEST boot:FAIL` line and powers
off: a broken boot is a fast test failure, not a hang.

## Boot entropy

Windows' loader gathers entropy from several sources and hands the
kernel a `BOOT_ENTROPY_LDR_RESULT`; `cng.sys` cannot start without it
(it asks for the head of the block with
`ZwQuerySystemInformation(SystemBootEntropyInformation)` and stops the
system with `0x5F` if that fails). nkload makes the same block, in
pages of its own whose address is `BootInfo::entropy`; the layout is in
`lib/ntabi/sysinfo.rs`, checked against the kernel's symbols, and the
rules for each source in `lib/bootinfo/entropy.rs`.

The records are what `cng.sys` reads, so they follow winload
10.0.19041: ten records, the first seven filled in winload's order
(seed file, external, TPM, time, ACPI `OEM0`, processor, UEFI), each with
the result code, status and length winload gives, and the counter
ticks the source took. What each source reads:

| Source | Read from | NK |
| --- | --- | --- |
| Seed file | `RNG\Seed` in the SYSTEM hive (`\NK\SYSTEM`) | read; the test hive has none, so not present (`STATUS_OBJECT_NAME_NOT_FOUND`) |
| External | `RNG\ExternalEntropy` in the same hive, hashed | as the seed file |
| TPM | the TPM's `GetRandom` | not present without a TCG protocol (`STATUS_NOT_FOUND`), as on QEMU; with one, reported as failed (`STATUS_NOT_SUPPORTED`): nkload does not drive a TPM |
| Time | cycle counter, counter frequency, firmware clock, loader time | always |
| ACPI `OEM0` | the table's body | read; QEMU has none |
| Processor | `RDSEED` (128 bytes), else `RDRAND` (24 KiB), hashed | x86-64, where the processor has either; never on arm64 |
| UEFI | `EFI_RNG_PROTOCOL`, 32 bytes | read; OVMF as NK boots it offers none |

The seeds (for `cng.sys`, for the kernel, for its debugger) come from
the SHA-512 hash of every record's entropy in slot order, as winload's
do. winload then draws them from an AES CTR_DRBG seeded with that
hash; nkload draws them as SHA-512 of the hash and a block counter, a
difference no binary can see.

The kernel copies the head of the block out once, to the first caller of
class `0x75`, and wipes it in the loader's block; every later call is
`STATUS_UNSUCCESSFUL`, as Windows answers. Once the boot-start and
system-start drivers have started, the head is wiped whether or not
anyone asked (`kernel/ex/entropy.rs`).

## Address space at kernel entry

nkload builds the direct map and the kernel image's mapping; the table
of ranges is in `doc/DESIGN.md` (Address space). The low half differs by
architecture at entry, and is the same soon after: firmware's runtime
regions at their physical addresses and nothing else.

- **x86-64:** nkload builds the identity map itself, in the same tables.
  It covers the regions firmware marks as needed at runtime (code
  executable, data not) and the loader's own code, which is still running
  when the tables are switched. Page zero and ordinary RAM are not mapped
  there, so a null dereference faults.
- **arm64:** nkload installs only the kernel half, in `TTBR1`; at entry
  `TTBR0` still holds firmware's identity map of everything, which
  nkload was running from. As soon as the kernel can allocate, it builds
  a table of its own for the low half from the memory map (runtime code
  writable and executable, runtime data writable, device registers as
  device memory) and replaces firmware's, together with the low-half
  fields of `TCR_EL1`, which become those of NK's table format
  (48-bit addresses, 4 KiB pages) whatever firmware's were. Every other
  processor adopts the same table as it starts. From then on a null
  dereference, or ordinary memory at its physical address, faults.
  nkload keeps firmware's `MAIR_EL1` rather than change memory
  attributes under live mappings; it looks up which attribute indices
  mean normal and device memory and passes them in `BootInfo`, and
  NK's tables use those.

## State at kernel entry

- Boot CPU only, interrupts masked, on a 32 KiB stack in the direct map
  whose top is a multiple of 64 KiB: the size and alignment of every
  kernel stack (`nk_bootinfo::KERNEL_STACK_SIZE`).
- One argument: a pointer to `BootInfo`.
- x86-64: `EFER.NXE` and `CR0.WP` set. arm64: EL1.
- Memory the loader allocated (kernel image, page tables, stack,
  `BootInfo`, driver files, the memory map itself) is typed
  `EfiLoaderData` in the memory map.

## Power off

The kernel calls UEFI `ResetSystem` at its physical address through the
identity map. The same path works on QEMU for both architectures and on
real hardware. NK never calls `SetVirtualAddressMap`.

Every call into firmware's runtime code is made through one function,
`hal::firmware_call`, on whichever processor and stack the caller is on;
an architecture hook on each side of the call switches to the System
process's address space (where firmware's runtime regions are
identity-mapped in the low half) and restores the caller's address space
afterwards. The arm64 code regions are executable while
writable, which relies on firmware having left `SCTLR_EL1.WXN` clear.

## Known limits

- Firmware runtime code regions are mapped writable and executable,
  because runtime driver images mix code and data.
- The direct map is a writable alias of all RAM, kernel text included, so
  the image's read-only mappings stop accidents, not a determined write.
- The stack cookie the loader gives each driver image, and the node of
  the UUIDs NK makes, have no entropy but the cycle counter and the
  clock (`doc/design/drivers.md`, "Loading a driver").
- The loader's boot stack has ordinary memory below it. The kernel
  leaves it for a guarded stack of its own as soon as it can allocate
  one; until then an overflow is caught on arm64 (by the alignment rule)
  but not on x86-64.
