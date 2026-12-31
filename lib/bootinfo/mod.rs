//! The block `nkload` hands to the kernel.
//!
//! This is NK's private contract between its own loader and kernel. No
//! driver sees it, so it deliberately does not imitate the Windows loader
//! parameter block. Both sides are built from the same source; `MAGIC` and
//! `VERSION` catch a stale loader paired with a new kernel.
//!
//! All addresses in the block are physical. The kernel reaches them through
//! the direct map at [`BootInfo::hhdm_base`].

#![forbid(unsafe_code)]

pub mod fbcon;
pub mod font8x16;

pub const MAGIC: u64 = u64::from_le_bytes(*b"NKBOOT\0\0");
pub const VERSION: u32 = 13;

/// Maximum byte size accepted for UEFI Secure Boot `db` or `dbx` variable
/// snapshots handed off by `nkload`.
pub const SECURE_BOOT_DB_MAX: u64 = 256 * 1024;

/// Where the loader maps things. Fixed, so the kernel can be linked and
/// debugged against known addresses.
pub const HHDM_BASE: u64 = 0xFFFF_8000_0000_0000;
pub const KERNEL_BASE: u64 = 0xFFFF_F800_0000_0000;

/// How many boot files the loader can hand over. The table is part of
/// [`BootInfo`], which the loader allocates by its size: an entry costs
/// its 48 bytes and nothing else.
pub const MAX_MODULES: usize = 256;
/// `BootInfo::flags`: booted directly from a flat Windows/WinPE volume
/// (`\Windows\System32\config\SYSTEM` instead of `\NK\drivers`).
pub const BOOT_FLAG_FLAT: u32 = 1 << 0;
/// `BootInfo::flags`: Windows PE (`MININT`) mode requested (`winpe=1` or `MININT`).
pub const BOOT_FLAG_WINPE: u32 = 1 << 1;
/// `BootInfo::flags`: booted from an untouched `\sources\boot.wim` + `$SDI0001` RAM disk.
pub const BOOT_FLAG_RAMDISK: u32 = 1 << 2;
/// Room for a boot file's name. A longer name is cut short, and the
/// kernel then finds no file of the full name.
pub const MODULE_NAME_LEN: usize = 32;
/// The name of the module that is the SYSTEM registry hive.
pub const HIVE_MODULE: &str = "SYSTEM";
/// The name of the module that is the registry overlay: keys and
/// values as text, to lay over the hive.
pub const OVERLAY_MODULE: &str = "OVERLAY";
/// Room for the kernel command line, including its NUL padding.
pub const CMDLINE_LEN: usize = 256;

/// Size of every kernel stack, the boot stack included.
///
/// A stack's top is a multiple of twice this size, so an address on the
/// stack has bit `KERNEL_STACK_SHIFT` set and the `KERNEL_STACK_SIZE`
/// bytes below the stack have it clear. That lets exception entry tell
/// that the stack has overflowed from the stack pointer alone, before it
/// stores anything (arm64, which takes exceptions on the current stack).
pub const KERNEL_STACK_SIZE: u64 = 1 << KERNEL_STACK_SHIFT;
pub const KERNEL_STACK_SHIFT: u32 = 16;

/// The highest stack top inside `len` bytes at `start`: a multiple of
/// twice the stack size with a whole stack below it. `None` if the range
/// has room for none; three stack sizes always do.
#[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
pub const fn stack_top_in(start: u64, len: u64) -> Option<u64> {
    let Some(end) = start.checked_add(len) else {
        return None;
    };
    let Some(min_top) = start.checked_add(KERNEL_STACK_SIZE) else {
        return None;
    };
    let top = end & !(2 * KERNEL_STACK_SIZE - 1);
    if top >= min_top && len >= KERNEL_STACK_SIZE {
        Some(top)
    } else {
        None
    }
}

/// Whether `address` lies in the unmapped stretch below the kernel stack
/// whose lowest address is `base`: where an overflowing stack lands.
/// A `base` of 0 means "no stack recorded" and matches nothing.
pub const fn below_stack(base: u64, address: u64) -> bool {
    base >= KERNEL_STACK_SIZE && address < base && address >= base - KERNEL_STACK_SIZE
}

/// `EFI_MEMORY_TYPE` values the kernel cares about.
pub const EFI_RESERVED: u32 = 0;
pub const EFI_LOADER_CODE: u32 = 1;
pub const EFI_LOADER_DATA: u32 = 2;
pub const EFI_BOOT_CODE: u32 = 3;
pub const EFI_BOOT_DATA: u32 = 4;
pub const EFI_RUNTIME_CODE: u32 = 5;
pub const EFI_RUNTIME_DATA: u32 = 6;
pub const EFI_CONVENTIONAL: u32 = 7;
pub const EFI_ACPI_RECLAIM: u32 = 9;
pub const EFI_ACPI_NVS: u32 = 10;
pub const EFI_MMIO: u32 = 11;
pub const EFI_MMIO_PORT: u32 = 12;
pub const EFI_PAL_CODE: u32 = 13;
/// `EFI_MEMORY_RUNTIME`: firmware needs this region after boot services.
pub const EFI_ATTR_RUNTIME: u64 = 1 << 63;

/// A file the loader read for the kernel (a driver image).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Module {
    pub phys: u64,
    pub size: u64,
    /// File name, NUL padded.
    pub name: [u8; MODULE_NAME_LEN],
}

impl Module {
    pub const EMPTY: Self = Self {
        phys: 0,
        size: 0,
        name: [0; MODULE_NAME_LEN],
    };

    /// The file name without its NUL padding.
    pub fn name(&self) -> &[u8] {
        let len = self
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(MODULE_NAME_LEN);
        &self.name[..len]
    }

    /// Store `name`, truncated to fit.
    pub fn set_name(&mut self, name: &[u8]) {
        let len = name.len().min(MODULE_NAME_LEN);
        self.name = [0; MODULE_NAME_LEN];
        self.name[..len].copy_from_slice(&name[..len]);
    }
}

/// The diagnostic serial port.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Serial {
    pub kind: u32,
    _pad: u32,
    /// I/O port number or physical MMIO address, by `kind`.
    pub base: u64,
}

impl Serial {
    pub const NONE: u32 = 0;
    /// 16550 on x86 I/O ports.
    pub const PORT_16550: u32 = 1;
    /// ARM PL011, memory mapped.
    pub const MMIO_PL011: u32 = 2;

    pub const fn new(kind: u32, base: u64) -> Self {
        Self {
            kind,
            _pad: 0,
            base,
        }
    }

    /// The port an ACPI SPCR table describes, if it is a kind NK has a
    /// driver for: a PL011 in memory (interface type 3) or a 16550 on
    /// I/O ports (types 0 and 1). `mmio` says the address is a memory
    /// address.
    pub const fn from_spcr(mmio: bool, interface: u8, address: u64) -> Option<Self> {
        match (mmio, interface) {
            (true, 3) => Some(Self::new(Self::MMIO_PL011, address)),
            (false, 0 | 1) => Some(Self::new(Self::PORT_16550, address)),
            _ => None,
        }
    }
}

/// Identifies the Windows system partition (the volume containing
/// `\Windows\System32\ntdll.dll`), discovered by `nkload` from UEFI
/// `SimpleFileSystem` + `DevicePath` Hard Drive nodes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemPartition {
    /// `SIG_NONE` (0), `SIG_MBR` (1), or `SIG_GPT` (2).
    pub sig_type: u8,
    pub _pad: [u8; 3],
    /// 1-based partition number from the UEFI Hard Drive device path.
    pub number: u32,
    /// Starting LBA of the partition.
    pub start_lba: u64,
    /// GPT partition GUID (when `sig_type == SIG_GPT`) or 4-byte MBR disk
    /// signature in `sig[0..4]` (when `sig_type == SIG_MBR`).
    pub sig: [u8; 16],
}

impl SystemPartition {
    pub const SIG_NONE: u8 = 0;
    pub const SIG_MBR: u8 = 1;
    pub const SIG_GPT: u8 = 2;

    pub const NONE: Self = Self {
        sig_type: Self::SIG_NONE,
        _pad: [0; 3],
        number: 0,
        start_lba: 0,
        sig: [0; 16],
    };

    pub const fn is_present(&self) -> bool {
        self.sig_type != Self::SIG_NONE
    }
}

/// Linear UEFI GOP framebuffer handed off from `nkload` to the kernel.
///
/// Format codes match Windows' `SYSTEM_PIXEL_FORMAT` enum used by
/// `SystemBootGraphicsInformation` (class 126):
/// - `0`: unknown / headless (absent)
/// - `2`: `R8G8B8X8` (`PixelRedGreenBlueReserved8BitPerColor`)
/// - `4`: `B8G8R8X8` (`PixelBlueGreenRedReserved8BitPerColor`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Framebuffer {
    /// Physical base address of the linear framebuffer, or 0 when absent.
    pub phys: u64,
    /// Total byte size of the framebuffer aperture reported by UEFI GOP.
    pub size: u64,
    /// Horizontal resolution in pixels.
    pub width: u32,
    /// Vertical resolution in pixels.
    pub height: u32,
    /// Pixels per scanline (`PixelsPerScanLine`, >= `width`).
    pub stride: u32,
    /// Windows `SYSTEM_PIXEL_FORMAT` (`2` = RGBX, `4` = BGRX).
    pub format: u32,
}

impl Framebuffer {
    pub const PIXEL_FORMAT_UNKNOWN: u32 = 0;
    pub const PIXEL_FORMAT_RGBX: u32 = 2;
    pub const PIXEL_FORMAT_BGRX: u32 = 4;

    pub const NONE: Self = Self {
        phys: 0,
        size: 0,
        width: 0,
        height: 0,
        stride: 0,
        format: Self::PIXEL_FORMAT_UNKNOWN,
    };

    /// Validate a linear 32-bpp GOP mode descriptor, rejecting zero dimensions,
    /// `stride < width`, unsupported/BLT-only pixel formats, integer overflow,
    /// or apertures smaller than `stride * 4 * height`.
    pub const fn validate(
        phys: u64,
        size: u64,
        width: u32,
        height: u32,
        stride: u32,
        format: u32,
    ) -> Option<Self> {
        if phys == 0 || (phys & 3) != 0 || width == 0 || height == 0 || stride < width {
            return None;
        }
        if format != Self::PIXEL_FORMAT_RGBX && format != Self::PIXEL_FORMAT_BGRX {
            return None;
        }
        let Some(row_bytes) = (stride as u64).checked_mul(4) else {
            return None;
        };
        let Some(needed) = row_bytes.checked_mul(height as u64) else {
            return None;
        };
        if size < needed || phys.checked_add(size).is_none() {
            return None;
        }
        Some(Self {
            phys,
            size,
            width,
            height,
            stride,
            format,
        })
    }

    pub const fn is_present(&self) -> bool {
        self.phys != 0 && self.width != 0 && self.height != 0
    }

    /// True if physical range `[addr, addr + len)` overlaps this framebuffer.
    pub const fn overlaps(&self, addr: u64, len: u64) -> bool {
        if !self.is_present() || len == 0 {
            return false;
        }
        let Some(end) = addr.checked_add(len) else {
            return true;
        };
        let Some(fb_end) = self.phys.checked_add(self.size) else {
            return true;
        };
        addr < fb_end && self.phys < end
    }
}

/// In-memory `$SDI0001` + untouched `boot.wim` RAM-disk image loaded by `nkload`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ramdisk {
    /// Physical address of the contiguous `$SDI0001` + `boot.wim` buffer, or 0 if absent.
    pub phys: u64,
    /// Total byte length of the `$SDI0001` + `boot.wim` buffer.
    pub size: u64,
    /// Byte offset of the `PART` NTFS boot volume inside the SDI buffer (`0x2000`).
    pub part_offset: u64,
    /// Byte length of the `PART` NTFS boot volume.
    pub part_size: u64,
    /// Byte offset of the `WIM` image inside the SDI buffer (`0x306000`).
    pub wim_offset: u64,
    /// Byte length of the untouched `boot.wim` image.
    pub wim_size: u64,
}

impl Ramdisk {
    pub const NONE: Self = Self {
        phys: 0,
        size: 0,
        part_offset: 0,
        part_size: 0,
        wim_offset: 0,
        wim_size: 0,
    };

    pub const fn is_present(&self) -> bool {
        self.phys != 0 && self.size != 0
    }

    pub const fn is_valid(&self) -> bool {
        if !self.is_present() {
            return self.phys == 0
                && self.size == 0
                && self.part_offset == 0
                && self.part_size == 0
                && self.wim_offset == 0
                && self.wim_size == 0;
        }
        let Some(part_end) = self.part_offset.checked_add(self.part_size) else {
            return false;
        };
        let Some(wim_end) = self.wim_offset.checked_add(self.wim_size) else {
            return false;
        };
        (self.phys & 0xFFF) == 0
            && self.phys.checked_add(self.size).is_some()
            && self.part_size != 0
            && part_end <= self.size
            && self.wim_size != 0
            && wim_end <= self.size
    }
}

/// UEFI Secure Boot state and immutable `db`/`dbx` signature-database copies
/// captured by `nkload` before `ExitBootServices`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureBootInfo {
    /// UEFI `SecureBoot` global variable (`1` = enabled, `0` = disabled).
    pub secure_boot: u8,
    /// UEFI `SetupMode` global variable (`1` = setup mode, `0` = user/deployed).
    pub setup_mode: u8,
    /// `1` when firmware exposed `SecureBoot` (Secure Boot capable), else `0`.
    pub capable: u8,
    /// `1` when UEFI `dbx` existed in firmware but exceeded [`SECURE_BOOT_DB_MAX`]
    /// or failed to read (signals kernel Code Integrity to fail closed).
    pub dbx_failed: u8,
    pub _pad: [u8; 4],
    /// Page-aligned physical address of the immutable UEFI `db` copy, or `0`.
    pub db_phys: u64,
    /// Byte length of the UEFI `db` copy, or `0`.
    pub db_size: u64,
    /// Page-aligned physical address of the immutable UEFI `dbx` copy, or `0`.
    pub dbx_phys: u64,
    /// Byte length of the UEFI `dbx` copy, or `0`.
    pub dbx_size: u64,
}

impl SecureBootInfo {
    pub const NONE: Self = Self {
        secure_boot: 0,
        setup_mode: 0,
        capable: 0,
        dbx_failed: 0,
        _pad: [0; 4],
        db_phys: 0,
        db_size: 0,
        dbx_phys: 0,
        dbx_size: 0,
    };

    pub const fn is_enabled(&self) -> bool {
        self.secure_boot == 1
    }

    pub const fn is_capable(&self) -> bool {
        self.capable == 1
    }

    pub const fn is_valid(&self) -> bool {
        if self.secure_boot > 1 || self.setup_mode > 1 || self.capable > 1 || self.dbx_failed > 1 {
            return false;
        }
        if self.secure_boot > self.capable {
            return false;
        }
        if self.dbx_failed == 1 && (self.dbx_phys != 0 || self.dbx_size != 0) {
            return false;
        }
        if !Self::valid_buf(self.db_phys, self.db_size)
            || !Self::valid_buf(self.dbx_phys, self.dbx_size)
        {
            return false;
        }
        true
    }

    const fn valid_buf(phys: u64, size: u64) -> bool {
        if size == 0 {
            return phys == 0;
        }
        phys != 0
            && (phys & 0xFFF) == 0
            && size <= SECURE_BOOT_DB_MAX
            && phys.checked_add(size).is_some()
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u32,
    pub nmodules: u32,
    pub hhdm_base: u64,
    /// The kernel image: where it sits in RAM and how many bytes.
    pub kernel_phys: u64,
    pub kernel_size: u64,
    /// The UEFI memory map as left by `ExitBootServices`: `mmap_len` bytes
    /// of descriptors, each `mmap_desc_size` bytes.
    pub mmap_phys: u64,
    pub mmap_len: u64,
    pub mmap_desc_size: u64,
    /// ACPI RSDP, or 0.
    pub rsdp: u64,
    /// `EFI_RUNTIME_SERVICES` table. Its code is identity mapped.
    pub efi_runtime: u64,
    pub serial: Serial,
    /// arm64 only: indices into `MAIR_EL1` for normal and device memory.
    pub mair_normal: u8,
    pub mair_device: u8,
    _pad: [u8; 2],
    /// Loader-discovered boot mode flags (`BOOT_FLAG_*`).
    pub flags: u32,
    /// Wall-clock time when the loader ran, as Windows counts it: 100 ns
    /// units since 1601-01-01 UTC. 0 if firmware could not say.
    pub boot_time: u64,
    /// The entropy the loader gathered, as Windows' loader hands it to
    /// its kernel: a `BOOT_ENTROPY_LDR_RESULT` (`nk-ntabi`) in pages of
    /// its own, which the kernel wipes once it has given the entropy
    /// out (`doc/BOOT.md`, Boot entropy).
    pub entropy: u64,
    /// The EFI System Partition (Windows "system partition") from which
    /// `nkload` was loaded via `EFI_LOADED_IMAGE_PROTOCOL.DeviceHandle`.
    pub system_partition: SystemPartition,
    /// The Windows OS volume (Windows "boot partition", holding
    /// `\Windows\System32\ntdll.dll`), if present on any UEFI filesystem.
    pub windows_partition: SystemPartition,
    /// Active UEFI GOP linear framebuffer, or [`Framebuffer::NONE`] if headless.
    pub framebuffer: Framebuffer,
    /// In-memory `$SDI0001` + `boot.wim` RAM-disk image, or [`Ramdisk::NONE`] if absent.
    pub ramdisk: Ramdisk,
    /// UEFI Secure Boot state and `db`/`dbx` snapshots captured by `nkload`.
    pub secure_boot: SecureBootInfo,
    /// The kernel command line: `key=value` words separated by spaces,
    /// NUL padded. Empty when the boot volume has no command-line file.
    pub cmdline: [u8; CMDLINE_LEN],
    /// The files the loader read for the kernel: every boot driver, by
    /// its file name, and the registry hive and the registry overlay,
    /// where there is one, as [`HIVE_MODULE`] and [`OVERLAY_MODULE`].
    pub modules: [Module; MAX_MODULES],
}

impl BootInfo {
    pub const fn new() -> Self {
        Self {
            magic: MAGIC,
            version: VERSION,
            nmodules: 0,
            hhdm_base: HHDM_BASE,
            kernel_phys: 0,
            kernel_size: 0,
            mmap_phys: 0,
            mmap_len: 0,
            mmap_desc_size: 0,
            rsdp: 0,
            efi_runtime: 0,
            serial: Serial::new(Serial::NONE, 0),
            mair_normal: 0,
            mair_device: 0,
            _pad: [0; 2],
            flags: 0,
            boot_time: 0,
            entropy: 0,
            system_partition: SystemPartition::NONE,
            windows_partition: SystemPartition::NONE,
            framebuffer: Framebuffer::NONE,
            ramdisk: Ramdisk::NONE,
            secure_boot: SecureBootInfo::NONE,
            cmdline: [0; CMDLINE_LEN],
            modules: [Module::EMPTY; MAX_MODULES],
        }
    }

    /// Store the command line read from the boot volume. Line ends and
    /// other control characters become spaces. `Err` if it does not fit
    /// or is not ASCII: a truncated option would silently change a test.
    pub fn set_cmdline(&mut self, text: &[u8]) -> Result<(), &'static str> {
        if text.len() >= CMDLINE_LEN {
            return Err("kernel command line is too long");
        }
        if !text.is_ascii() {
            return Err("kernel command line is not ASCII");
        }
        self.cmdline = [0; CMDLINE_LEN];
        for (dst, &src) in self.cmdline.iter_mut().zip(text) {
            *dst = if src < b' ' { b' ' } else { src };
        }
        Ok(())
    }

    /// The command line without its padding.
    pub fn cmdline(&self) -> &str {
        let len = self
            .cmdline
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(CMDLINE_LEN);
        core::str::from_utf8(&self.cmdline[..len]).unwrap_or("")
    }

    /// The value of the command-line word `key=value`, if present. The
    /// last occurrence wins.
    pub fn option(&self, key: &str) -> Option<&str> {
        self.cmdline()
            .split(' ')
            .filter_map(|word| word.split_once('='))
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
            .next_back()
    }

    pub fn is_valid(&self) -> bool {
        if self.magic != MAGIC || self.version != VERSION {
            return false;
        }
        if (self.nmodules as usize) > MAX_MODULES {
            return false;
        }
        if self.mair_normal >= 8 || self.mair_device >= 8 {
            return false;
        }
        if self.kernel_size != 0
            && (self.kernel_phys == 0 || self.kernel_phys.checked_add(self.kernel_size).is_none())
        {
            return false;
        }
        if self.mmap_len != 0
            && (self.mmap_phys == 0
                || self.mmap_desc_size < 40
                || (self.mmap_len as usize) > (1 << 20)
                || self.mmap_phys.checked_add(self.mmap_len).is_none())
        {
            return false;
        }
        for m in self.modules() {
            if m.size != 0 && (m.phys == 0 || m.phys.checked_add(m.size).is_none()) {
                return false;
            }
        }
        let fb = self.framebuffer;
        if (fb.phys != 0 || fb.width != 0 || fb.height != 0)
            && Framebuffer::validate(fb.phys, fb.size, fb.width, fb.height, fb.stride, fb.format)
                .is_none()
        {
            return false;
        }
        if !self.ramdisk.is_valid() {
            return false;
        }
        if !self.secure_boot.is_valid() {
            return false;
        }
        true
    }

    pub fn modules(&self) -> &[Module] {
        &self.modules[..(self.nmodules as usize).min(MAX_MODULES)]
    }

    /// True when `nkload` booted directly from a flat Windows/WinPE volume.
    pub fn is_flat(&self) -> bool {
        self.flags & BOOT_FLAG_FLAT != 0
    }

    /// True when `nkload` loaded an in-memory `$SDI0001` + `boot.wim` RAM disk.
    pub fn is_ramdisk(&self) -> bool {
        self.flags & BOOT_FLAG_RAMDISK != 0 && self.ramdisk.is_present()
    }

    /// Maximum logical processors per Windows processor group, parsed from
    /// `groupsize=<N>` on the kernel command line (`1..=64`, default `64`,
    /// matching Windows' `bcdedit /set groupsize <N>`).
    pub fn groupsize(&self) -> u8 {
        self.option("groupsize")
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|&n| (1..=64).contains(&n))
            .unwrap_or(64)
    }

    /// True when WinPE (`MININT`) semantics are active (`BOOT_FLAG_WINPE`,
    /// `winpe=1`, or `MININT` in the command line).
    pub fn is_winpe(&self) -> bool {
        self.flags & BOOT_FLAG_WINPE != 0
            || self.option("winpe") == Some("1")
            || self
                .cmdline()
                .split_ascii_whitespace()
                .any(|w| w.eq_ignore_ascii_case("MININT"))
    }
}

/// One region of the UEFI memory map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemRegion {
    pub kind: u32,
    pub phys: u64,
    pub pages: u64,
    pub attr: u64,
}

impl MemRegion {
    pub fn end(&self) -> u64 {
        self.phys.saturating_add(self.pages.saturating_mul(4096))
    }

    /// Cacheable ordinary RAM: excludes device MMIO, reserved, unusable,
    /// ACPI NVS, and PAL memory so speculative accesses never touch
    /// chipset/firmware-reserved ranges.
    pub fn is_ram(&self) -> bool {
        matches!(
            self.kind,
            EFI_LOADER_CODE
                | EFI_LOADER_DATA
                | EFI_BOOT_CODE
                | EFI_BOOT_DATA
                | EFI_RUNTIME_CODE
                | EFI_RUNTIME_DATA
                | EFI_CONVENTIONAL
                | EFI_ACPI_RECLAIM
        )
    }

    /// Firmware-reserved memory (`EFI_RESERVED`, `EFI_ACPI_NVS`, `EFI_PAL_CODE`):
    /// not cacheable ordinary RAM, but not device MMIO either. Firmware may
    /// place ACPI tables (RSDP/XSDT/DSDT) here, so the direct map covers it
    /// with Normal Non-Cacheable (`Prot::WC`) rather than `Prot::DEVICE` so
    /// unaligned table reads never alignment-fault on arm64 while avoiding
    /// speculative cache-line fills.
    pub fn is_firmware_mem(&self) -> bool {
        matches!(self.kind, EFI_RESERVED | EFI_ACPI_NVS | EFI_PAL_CODE)
    }

    /// Whether the `len` bytes at `addr` all lie in this region.
    pub fn contains(&self, addr: u64, len: u64) -> bool {
        addr.checked_add(len)
            .is_some_and(|end| self.phys <= addr && end <= self.end())
    }

    /// Whether any of the `len` bytes at `start` lie in this region.
    pub fn overlaps(&self, start: u64, len: u64) -> bool {
        if len == 0 || self.pages == 0 {
            return false;
        }
        let end = start.saturating_add(len);
        self.phys < end && self.end() > start
    }

    /// What firmware still needs this region for once the kernel runs,
    /// if anything: the loader keeps such memory mapped where it is.
    pub fn firmware_use(&self) -> Option<FirmwareUse> {
        match self.kind {
            EFI_LOADER_CODE => Some(FirmwareUse::LoaderCode),
            EFI_RUNTIME_CODE => Some(FirmwareUse::RuntimeCode),
            EFI_MMIO | EFI_MMIO_PORT if self.attr & EFI_ATTR_RUNTIME != 0 => {
                Some(FirmwareUse::RuntimeMmio)
            }
            _ if self.attr & EFI_ATTR_RUNTIME != 0 => Some(FirmwareUse::RuntimeData),
            _ => None,
        }
    }
}

/// Why a region stays mapped at its physical address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareUse {
    /// The loader's own code, running until it jumps to the kernel.
    LoaderCode,
    /// Code of UEFI runtime services.
    RuntimeCode,
    /// Cacheable data of UEFI runtime services.
    RuntimeData,
    /// Memory-mapped device registers used by UEFI runtime services (`EFI_MMIO`
    /// or `EFI_MMIO_PORT` with `EFI_ATTR_RUNTIME`).
    RuntimeMmio,
}

/// Whether the `len` bytes at `addr` lie within one region of the map,
/// of any kind: memory firmware has described, as opposed to an address
/// it never mentioned.
#[cfg(test)]
pub fn described(map: &[u8], desc_size: usize, addr: u64, len: u64) -> bool {
    described_source(map, desc_size, addr, len)
}

/// [`described`] over any [`nk_pod::ByteSource`] (avoids forming `&[u8]` over
/// firmware- or loader-owned memory).
pub fn described_source(
    map: &(impl nk_pod::ByteSource + ?Sized),
    desc_size: usize,
    addr: u64,
    len: u64,
) -> bool {
    regions(map, desc_size).any(|r| r.contains(addr, len))
}

/// Iterate a raw UEFI memory map. Firmware chooses the descriptor size, so
/// it is not `size_of` anything: step by `desc_size`.
pub fn regions<S: nk_pod::ByteSource>(map: S, desc_size: usize) -> impl Iterator<Item = MemRegion> {
    let step = desc_size.max(40);
    let count = map.len() / step;
    (0..count).map(move |i| {
        let base = i * step;
        MemRegion {
            kind: map.get_u64_le(base).unwrap_or(0) as u32,
            phys: map.get_u64_le(base + 8).unwrap_or(0),
            pages: map.get_u64_le(base + 24).unwrap_or(0),
            attr: map.get_u64_le(base + 32).unwrap_or(0),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(kind: u32, phys: u64, pages: u64, attr: u64, size: usize) -> Vec<u8> {
        let mut d = vec![0xEE; size];
        d[..8].copy_from_slice(&u64::from(kind).to_le_bytes());
        d[8..16].copy_from_slice(&phys.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d[32..40].copy_from_slice(&attr.to_le_bytes());
        d
    }

    #[test]
    fn regions_step_by_firmware_descriptor_size() {
        // OVMF uses 48-byte descriptors although the struct is 40 bytes.
        let mut map = desc(EFI_CONVENTIONAL, 0x10_0000, 256, 0xF, 48);
        map.extend(desc(EFI_MMIO, 0xFEC0_0000, 1, EFI_ATTR_RUNTIME, 48));
        let r: Vec<MemRegion> = regions(map.as_slice(), 48).collect();
        assert_eq!(r.len(), 2);
        assert_eq!(
            (r[0].kind, r[0].phys, r[0].end()),
            (EFI_CONVENTIONAL, 0x10_0000, 0x20_0000)
        );
        assert!(r[0].is_ram() && !r[1].is_ram());
        assert_eq!(r[1].attr, EFI_ATTR_RUNTIME);
    }

    const MMIO_ATTR: u64 = EFI_ATTR_RUNTIME | 1;

    /// A machine: low RAM, a hole, more RAM, flash for runtime services,
    /// and RAM above 4 GiB.
    fn machine() -> Vec<u8> {
        let mut map = desc(EFI_CONVENTIONAL, 0, 0xA0, 0xF, 48);
        map.extend(desc(EFI_LOADER_CODE, 0x10_0000, 0x100, 0xF, 48));
        map.extend(desc(EFI_CONVENTIONAL, 0x20_0000, 0x7FE00, 0xF, 48));
        map.extend(desc(EFI_RUNTIME_CODE, 0x8000_0000, 0x10, MMIO_ATTR, 48));
        map.extend(desc(6, 0x8001_0000, 0x10, MMIO_ATTR, 48));
        map.extend(desc(EFI_MMIO, 0xFFC0_0000, 0x400, MMIO_ATTR, 48));
        map.extend(desc(EFI_CONVENTIONAL, 0x1_0000_0000, 0x4_0000, 0xF, 48));
        map
    }

    #[test]
    fn bootinfo_is_valid_checks_field_bounds() {
        let mut info = BootInfo::new();
        assert!(info.is_valid());
        info.nmodules = (MAX_MODULES + 1) as u32;
        assert!(!info.is_valid());
        info.nmodules = 0;
        info.mair_normal = 8;
        assert!(!info.is_valid());
        info.mair_normal = 0;
        info.kernel_size = 0x1000;
        assert!(!info.is_valid());
        info.kernel_phys = 0x10_0000;
        assert!(info.is_valid());
        info.mmap_len = 48;
        info.mmap_desc_size = 16;
        assert!(!info.is_valid());
        info.mmap_desc_size = 48;
        assert!(!info.is_valid()); // mmap_phys == 0
        info.mmap_phys = 0x20_0000;
        assert!(info.is_valid());
        info.nmodules = 1;
        info.modules[0].size = 0x1000;
        assert!(!info.is_valid()); // module phys == 0
        info.modules[0].phys = 0x30_0000;
        assert!(info.is_valid());
        info.framebuffer.width = 800;
        info.framebuffer.height = 600;
        info.framebuffer.stride = 800;
        info.framebuffer.phys = 0;
        assert!(!info.is_valid());
        info.framebuffer.phys = 0xE000_0000;
        info.framebuffer.size = 800 * 600 * 4;
        info.framebuffer.format = Framebuffer::PIXEL_FORMAT_RGBX;
        assert!(info.is_valid());
        info.framebuffer.size = 800 * 600 * 4 - 4;
        assert!(!info.is_valid());

        // Overflowing `stack_top_in`, `MemRegion::end`, and zero-len/zero-page `overlaps`.
        assert_eq!(stack_top_in(u64::MAX - 0x100, 0x200), None);
        let hi = MemRegion {
            kind: EFI_CONVENTIONAL,
            phys: u64::MAX - 0x1000,
            pages: 100,
            attr: 0,
        };
        assert_eq!(hi.end(), u64::MAX);
        assert!(!hi.overlaps(u64::MAX - 0x800, 0));
        let empty = MemRegion {
            kind: EFI_CONVENTIONAL,
            phys: 0x20_1000,
            pages: 0,
            attr: 0,
        };
        assert!(!empty.overlaps(0x20_0000, 0x20_0000));
    }

    #[test]
    fn memory_is_described_if_one_region_holds_all_of_it() {
        let map = machine();
        assert!(described(&map, 48, 0x20_0000, 0x1000));
        assert!(described(&map, 48, 0, 0xA_0000));
        // Device registers are described too.
        assert!(described(&map, 48, 0xFFC0_0000, 4));
        // The last byte of a region, and one past it.
        assert!(described(&map, 48, 0xA_0000 - 1, 1));
        assert!(!described(&map, 48, 0xA_0000 - 1, 2));
        assert!(!described(&map, 48, 0xA_0000, 1));
        // Never mentioned.
        assert!(!described(&map, 48, 0x9000_0000, 1));
        // Spanning two regions that touch: no one region holds it.
        assert!(!described(&map, 48, 0x1F_F000, 0x2000));
        // A length that wraps the address space is not inside anything.
        assert!(!described(&map, 48, 0x20_0000, u64::MAX));
        assert!(!described(&[], 48, 0, 0));
    }

    #[test]
    fn a_region_contains_and_overlaps_by_its_bounds() {
        let r = MemRegion {
            kind: EFI_CONVENTIONAL,
            phys: 0x8000,
            pages: 1,
            attr: 0,
        };
        assert!(r.contains(0x8000, 0x1000));
        assert!(r.contains(0x8FFF, 1));
        assert!(r.contains(0x9000, 0), "nothing, at the very end");
        assert!(!r.contains(0x7FFF, 2));
        assert!(!r.contains(0x8001, 0x1000));
        assert!(!r.contains(u64::MAX, 2));
        assert!(r.overlaps(0x7000, 0x1001));
        assert!(!r.overlaps(0x7000, 0x1000));
        assert!(r.overlaps(0x8FFF, 0x4000));
        assert!(!r.overlaps(0x9000, 0x4000));
    }

    #[test]
    fn firmware_keeps_its_runtime_memory_and_the_loader_its_code() {
        let region = |kind, attr| MemRegion {
            kind,
            phys: 0,
            pages: 1,
            attr,
        };
        assert_eq!(
            region(EFI_LOADER_CODE, 0xF).firmware_use(),
            Some(FirmwareUse::LoaderCode)
        );
        assert_eq!(
            region(EFI_RUNTIME_CODE, MMIO_ATTR).firmware_use(),
            Some(FirmwareUse::RuntimeCode)
        );
        // Runtime code is code whatever its attributes say.
        assert_eq!(
            region(EFI_RUNTIME_CODE, 0).firmware_use(),
            Some(FirmwareUse::RuntimeCode)
        );
        // Runtime data, and device registers runtime services use.
        assert_eq!(
            region(6, MMIO_ATTR).firmware_use(),
            Some(FirmwareUse::RuntimeData)
        );
        assert_eq!(
            region(EFI_MMIO, MMIO_ATTR).firmware_use(),
            Some(FirmwareUse::RuntimeMmio)
        );
        assert_eq!(
            region(EFI_MMIO_PORT, MMIO_ATTR).firmware_use(),
            Some(FirmwareUse::RuntimeMmio)
        );
        // Everything else is the kernel's to map as it likes.
        assert_eq!(region(EFI_CONVENTIONAL, 0xF).firmware_use(), None);
        assert_eq!(region(EFI_MMIO, 1).firmware_use(), None);
        assert_eq!(region(2, 0xF).firmware_use(), None);
    }

    #[test]
    fn the_serial_port_is_what_the_spcr_describes_if_nk_can_drive_it() {
        assert_eq!(
            Serial::from_spcr(true, 3, 0x0900_0000),
            Some(Serial::new(Serial::MMIO_PL011, 0x0900_0000))
        );
        for interface in [0, 1] {
            assert_eq!(
                Serial::from_spcr(false, interface, 0x3F8),
                Some(Serial::new(Serial::PORT_16550, 0x3F8))
            );
        }
        // A 16550 in memory and a PL011 on I/O ports have no driver.
        assert_eq!(Serial::from_spcr(true, 0, 0x1000), None);
        assert_eq!(Serial::from_spcr(true, 1, 0x1000), None);
        assert_eq!(Serial::from_spcr(false, 3, 0x3F8), None);
        // Nor do the other interface types.
        assert_eq!(Serial::from_spcr(true, 2, 0x1000), None);
        assert_eq!(Serial::from_spcr(false, 2, 0x3F8), None);
        assert_eq!(Serial::from_spcr(true, 0x12, 0x1000), None);
    }

    #[test]
    fn regions_ignore_trailing_partial_descriptor() {
        let mut map = desc(EFI_CONVENTIONAL, 0, 1, 0, 48);
        map.extend([0u8; 20]);
        assert_eq!(regions(map.as_slice(), 48).count(), 1);
        assert_eq!(
            regions(map.as_slice(), 0).count(),
            1,
            "a bogus size must not divide by zero"
        );
    }

    #[test]
    fn module_names() {
        let mut m = Module::EMPTY;
        m.set_name(b"null.sys");
        assert_eq!(m.name(), b"null.sys");
        m.set_name(&[b'x'; 40]);
        assert_eq!(m.name().len(), MODULE_NAME_LEN);
    }

    #[test]
    fn the_modules_are_the_ones_the_loader_counted() {
        let mut info = BootInfo::new();
        assert!(info.modules().is_empty());
        for (i, name) in [&b"null.sys"[..], b"sioctl.sys"].into_iter().enumerate() {
            info.modules[i].set_name(name);
            info.modules[i].size = 100 + i as u64;
            info.nmodules += 1;
        }
        let listed: Vec<_> = info.modules().iter().map(|m| (m.name(), m.size)).collect();
        assert_eq!(listed, [(&b"null.sys"[..], 100), (b"sioctl.sys", 101)]);
        // A count the table cannot hold is not believed: reading a
        // damaged structure stays inside it.
        info.nmodules = MAX_MODULES as u32;
        assert_eq!(info.modules().len(), MAX_MODULES);
        info.nmodules = MAX_MODULES as u32 + 1;
        assert_eq!(info.modules().len(), MAX_MODULES);
        info.nmodules = u32::MAX;
        assert_eq!(info.modules().len(), MAX_MODULES);
    }

    #[test]
    fn layout_is_stable() {
        // Both loader and kernel are built from this source, but a silent
        // layout change should still be a deliberate VERSION bump.
        assert_eq!(size_of::<Module>(), 48);
        assert_eq!(size_of::<SystemPartition>(), 32);
        assert_eq!(size_of::<Framebuffer>(), 32);
        assert_eq!(size_of::<Ramdisk>(), 48);
        assert_eq!(size_of::<SecureBootInfo>(), 40);
        assert_eq!(
            size_of::<BootInfo>(),
            120 + 2 * size_of::<SystemPartition>()
                + size_of::<Framebuffer>()
                + size_of::<Ramdisk>()
                + size_of::<SecureBootInfo>()
                + CMDLINE_LEN
                + 48 * MAX_MODULES
        );
        assert!(BootInfo::new().is_valid());
        let mut bi = BootInfo::new();
        assert!(!bi.is_flat());
        assert!(!bi.is_winpe());
        assert!(!bi.is_ramdisk());
        bi.flags |= BOOT_FLAG_FLAT;
        assert!(bi.is_flat());
        bi.set_cmdline(b"winpe=1").unwrap();
        assert!(bi.is_winpe());
        bi.set_cmdline(b"MININT").unwrap();
        assert!(bi.is_winpe());
        bi.set_cmdline(b"boot=os").unwrap();
        assert!(!bi.is_winpe());
        bi.flags |= BOOT_FLAG_WINPE;
        assert!(bi.is_winpe());
        bi.flags |= BOOT_FLAG_RAMDISK;
        bi.ramdisk = Ramdisk {
            phys: 0x1000_0000,
            size: 0x0040_0000,
            part_offset: 0x2000,
            part_size: 0x0030_3C00,
            wim_offset: 0x0030_6000,
            wim_size: 0x000F_A000,
        };
        assert!(bi.is_ramdisk());
        assert!(bi.is_valid());
        bi.ramdisk.wim_size = 0x0020_0000;
        assert!(!bi.is_valid());
    }

    #[test]
    fn stack_tops() {
        const S: u64 = KERNEL_STACK_SIZE;
        // Three stack sizes hold a stack wherever they start.
        for start in [
            0x10_0000,
            0x10_1000,
            0x10_7000,
            0x10_8000,
            0x10_F000,
            0x7FFF_F000,
        ] {
            let top = stack_top_in(start, 3 * S).expect("room for a stack");
            assert_eq!(top % (2 * S), 0);
            assert!(top - S >= start && top <= start + 3 * S);
            // On the stack the bit is set; in the size below it, clear.
            for sp in [top - 8, top - S] {
                assert_ne!(sp >> KERNEL_STACK_SHIFT & 1, 0, "{sp:#x}");
            }
            for sp in [top - S - 8, top - 2 * S] {
                assert_eq!(sp >> KERNEL_STACK_SHIFT & 1, 0, "{sp:#x}");
            }
        }
        assert_eq!(
            stack_top_in(2 * S, S),
            None,
            "an aligned top with no stack below"
        );
        assert_eq!(stack_top_in(S, S), Some(2 * S));
        assert_eq!(stack_top_in(S + 0x1000, S), None);
        assert_eq!(stack_top_in(0x1000, 0x1000), None);
    }

    #[test]
    fn the_gap_below_a_stack() {
        const S: u64 = KERNEL_STACK_SIZE;
        let base = 0xFFFF_F880_0000_8000;
        assert!(below_stack(base, base - 8));
        assert!(below_stack(base, base - S));
        assert!(!below_stack(base, base), "the stack itself");
        assert!(!below_stack(base, base + 64));
        assert!(!below_stack(base, base - S - 8), "below the gap");
        assert!(!below_stack(0, 0x1000), "no stack recorded");
        assert!(!below_stack(0, u64::MAX));
        assert!(!below_stack(S / 2, 0), "a base too low to have a gap");
    }

    #[test]
    fn cmdline_options() {
        let mut info = BootInfo::new();
        assert_eq!(info.cmdline(), "");
        assert_eq!(info.option("test"), None);
        info.set_cmdline(b"test=neg.panic  cpus=4\r\n").unwrap();
        assert_eq!(info.option("test"), Some("neg.panic"));
        assert_eq!(info.option("cpus"), Some("4"));
        assert_eq!(info.option("cpu"), None, "a key is matched whole");
        assert_eq!(info.option("neg.panic"), None, "values are not keys");
        info.set_cmdline(b"test=a test=b").unwrap();
        assert_eq!(info.option("test"), Some("b"), "the last word wins");
        info.set_cmdline(b"test=").unwrap();
        assert_eq!(info.option("test"), Some(""));
    }

    #[test]
    fn groupsize_option() {
        let mut info = BootInfo::new();
        assert_eq!(info.groupsize(), 64);
        info.set_cmdline(b"groupsize=2").unwrap();
        assert_eq!(info.groupsize(), 2);
        info.set_cmdline(b"test=smp groupsize=16 cpus=32").unwrap();
        assert_eq!(info.groupsize(), 16);
        info.set_cmdline(b"groupsize=0").unwrap();
        assert_eq!(info.groupsize(), 64);
        info.set_cmdline(b"groupsize=65").unwrap();
        assert_eq!(info.groupsize(), 64);
        info.set_cmdline(b"groupsize=bogus").unwrap();
        assert_eq!(info.groupsize(), 64);
        info.set_cmdline(b"groupsize=1 groupsize=4").unwrap();
        assert_eq!(info.groupsize(), 4);
    }

    #[test]
    fn cmdline_rejects_what_it_cannot_hold() {
        let mut info = BootInfo::new();
        assert!(info.set_cmdline(&[b'a'; CMDLINE_LEN]).is_err());
        assert!(info.set_cmdline(&[b'a'; CMDLINE_LEN - 1]).is_ok());
        assert_eq!(info.cmdline().len(), CMDLINE_LEN - 1);
        assert!(info.set_cmdline("test=\u{e9}".as_bytes()).is_err());
    }

    #[test]
    fn framebuffer_validation_and_overlap() {
        let fb = Framebuffer::validate(
            0x8000_0000,
            1280 * 800 * 4,
            1280,
            800,
            1280,
            Framebuffer::PIXEL_FORMAT_BGRX,
        )
        .expect("valid BGRX 1280x800");
        assert!(fb.is_present());
        assert!(fb.overlaps(0x8000_0000, 0x1000));
        assert!(fb.overlaps(0x7FFF_F000, 0x2000));
        assert!(!fb.overlaps(0x7FFF_F000, 0x1000));
        assert!(!fb.overlaps(0x8000_0000 + fb.size, 0x1000));
        assert!(!Framebuffer::NONE.is_present());
        assert!(!Framebuffer::NONE.overlaps(0, 0x1000));
        // Reject zero phys/dims, stride < width, bad format, short aperture, overflow.
        assert!(Framebuffer::validate(0, 4096, 1, 1, 1, 4).is_none());
        assert!(Framebuffer::validate(0x1002, 4096, 1, 1, 1, 4).is_none());
        assert!(Framebuffer::validate(0x1000, 4096, 0, 1, 1, 4).is_none());
        assert!(Framebuffer::validate(0x1000, 4096, 10, 1, 8, 4).is_none());
        assert!(Framebuffer::validate(0x1000, 4096, 1, 1, 1, 0).is_none());
        assert!(Framebuffer::validate(0x1000, 4096, 1, 1, 1, 3).is_none());
        assert!(Framebuffer::validate(0x1000, 1280 * 800 * 4 - 4, 1280, 800, 1280, 4).is_none());
        assert!(Framebuffer::validate(u64::MAX - 0x100, 0x1000, 1, 1, 1, 2).is_none());
    }

    #[test]
    fn ramdisk_validation_requires_page_alignment() {
        let valid = Ramdisk {
            phys: 0x1000_0000,
            size: 0x40_0000,
            part_offset: 0x2000,
            part_size: 0x10_0000,
            wim_offset: 0x30_6000,
            wim_size: 0xF_A000,
        };
        assert!(valid.is_valid());
        let unaligned = Ramdisk {
            phys: 0x1000_0004,
            ..valid
        };
        assert!(!unaligned.is_valid());
        assert!(Ramdisk::NONE.is_valid());
    }

    #[test]
    fn secure_boot_info_validation() {
        assert!(SecureBootInfo::NONE.is_valid());
        assert!(!SecureBootInfo::NONE.is_enabled());
        assert!(!SecureBootInfo::NONE.is_capable());

        let valid = SecureBootInfo {
            secure_boot: 1,
            setup_mode: 0,
            capable: 1,
            dbx_failed: 0,
            _pad: [0; 4],
            db_phys: 0x2000_0000,
            db_size: 2048,
            dbx_phys: 0x2000_2000,
            dbx_size: 4096,
        };
        assert!(valid.is_valid());
        assert!(valid.is_enabled());
        assert!(valid.is_capable());

        assert!(
            !(SecureBootInfo {
                capable: 0,
                ..valid
            })
            .is_valid()
        );
        assert!(
            !(SecureBootInfo {
                dbx_failed: 2,
                ..valid
            })
            .is_valid()
        );
        assert!(
            !(SecureBootInfo {
                dbx_failed: 1,
                ..valid
            })
            .is_valid()
        );
        assert!(
            (SecureBootInfo {
                dbx_failed: 1,
                dbx_phys: 0,
                dbx_size: 0,
                ..valid
            })
            .is_valid()
        );

        // Reject invalid flag values, unaligned addresses, oversized buffers, or orphan phys.
        assert!(
            !(SecureBootInfo {
                secure_boot: 2,
                ..valid
            })
            .is_valid()
        );
        assert!(
            !(SecureBootInfo {
                setup_mode: 2,
                ..valid
            })
            .is_valid()
        );
        assert!(
            !(SecureBootInfo {
                capable: 2,
                ..valid
            })
            .is_valid()
        );
        assert!(
            !(SecureBootInfo {
                db_phys: 0x2000_0004,
                ..valid
            })
            .is_valid()
        );
        assert!(
            !(SecureBootInfo {
                db_size: SECURE_BOOT_DB_MAX + 1,
                ..valid
            })
            .is_valid()
        );
        assert!(
            !(SecureBootInfo {
                dbx_size: 0,
                ..valid
            })
            .is_valid()
        );
        assert!(
            !(SecureBootInfo {
                dbx_phys: 0,
                ..valid
            })
            .is_valid()
        );
    }
}
