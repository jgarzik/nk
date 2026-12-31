//! nkload: NK's UEFI loader.
//!
//! Stands where Windows has `bootmgfw.efi` and `winload.efi`: firmware
//! starts it from the EFI system partition, it reads the kernel and the
//! boot drivers from `\NK`, maps the kernel, leaves boot services and
//! jumps. What it hands over is described in `nk_lib::bootinfo`.

#![no_std]
#![no_main]
#![deny(clippy::cast_possible_truncation, clippy::cast_sign_loss)]

extern crate alloc;

#[cfg_attr(target_arch = "x86_64", path = "arch/x86_64.rs")]
#[cfg_attr(target_arch = "aarch64", path = "arch/aarch64.rs")]
mod arch;
mod efi;
mod entropy;
mod logic;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use logic::firmware::{BlockRam, block_ram_kind, page_ram_kind, ram_top, windows_time};
use logic::wim;
use nk_lib::bootinfo::{
    BOOT_FLAG_FLAT, BOOT_FLAG_RAMDISK, BOOT_FLAG_WINPE, BootInfo, FirmwareUse, HHDM_BASE,
    HIVE_MODULE, KERNEL_BASE, KERNEL_STACK_SIZE, MAX_MODULES, MODULE_NAME_LEN, Module,
    OVERLAY_MODULE, Ramdisk, Serial, regions, stack_top_in,
};
use nk_lib::memory::Pa;
use nk_lib::memory::pt::{self, Prot, TableMem};
use nk_lib::pe::Pe;
use nk_lib::registry::regf::Regf;

#[global_allocator]
static POOL: efi::Pool = efi::Pool;

const KERNEL_PATH: &str = "\\NK\\nkkrnl.exe";
const DRIVER_DIR: &str = "\\NK\\drivers";
/// Optional: the SYSTEM registry hive, handed over as one more module.
const HIVE_PATH: &str = "\\NK\\SYSTEM";
const OVERLAY_PATH: &str = "\\NK\\OVERLAY";
/// Flat-boot Windows/WinPE SYSTEM hive path, relative to a flat root.
const FLAT_HIVE_PATH: &str = "\\Windows\\System32\\config\\SYSTEM";
/// Boot bundle root: a `\Windows\...` mirror of an installed system's SYSTEM
/// hive and boot-start driver closure, for a system volume UEFI cannot read
/// (`doc/BOOT.md`).
const BUNDLE_ROOT: &str = "\\NK\\boot";
/// Untouched WinPE/Setup WIM image and System Deployment Image paths.
const WIM_PATH: &str = "\\sources\\boot.wim";
const SDI_PATH: &str = "\\boot\\boot.sdi";
/// Optional: one line of `key=value` words for the kernel.
const CMDLINE_PATH: &str = "\\NK\\cmdline.txt";
/// Lossless `u64 -> usize` conversion on NK's 64-bit targets (`x86_64` and `aarch64`),
/// compile-time checked via `assert!(usize::BITS == 64)`.
#[inline]
pub(crate) const fn usize_from_u64(v: u64) -> usize {
    const { assert!(usize::BITS == 64) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NK targets 64-bit platforms exclusively (compile-time asserted)"
    )]
    {
        v as usize
    }
}

/// Room for one kernel stack at the alignment the kernel requires.
const STACK_PAGES: usize = 3 * usize_from_u64(KERNEL_STACK_SIZE) / 4096;
/// Room for the final memory map; firmware maps are a few KiB.
const MMAP_PAGES: usize = 16;
const BLOCK_2M: u64 = 2 << 20;

/// Serial port used by the post-`ExitBootServices` panic handler (defaults to
/// the architecture default and updated once SPCR is parsed).
static PANIC_SERIAL_KIND: AtomicU32 = AtomicU32::new(arch::DEFAULT_SERIAL.kind);
static PANIC_SERIAL_BASE: AtomicU64 = AtomicU64::new(arch::DEFAULT_SERIAL.base);

/// Page tables in firmware-allocated pages, reached by physical address
/// (firmware identity-maps RAM).
struct Tables<'a>(&'a efi::Boot);

impl TableMem for Tables<'_> {
    fn alloc_table(&mut self) -> Option<Pa> {
        self.0.alloc_pages(1).map(Pa::new)
    }

    fn read(&self, table: Pa, index: usize) -> u64 {
        let slot = (table.raw() as *const u64).wrapping_add(index);
        // SAFETY: `table` came from `alloc_table`: a live, identity-mapped
        // page of 512 entries; `index` is below 512.
        unsafe { slot.read() }
    }

    fn write(&mut self, table: Pa, index: usize, entry: u64) {
        let slot = (table.raw() as *mut u64).wrapping_add(index);
        // SAFETY: `table` came from `alloc_table`: a live, identity-mapped
        // page of 512 entries; `index` is below 512 and nothing else
        // references table pages.
        unsafe { slot.write(entry) }
    }
}

struct Identity;

impl nk_lib::acpi::PhysMem for Identity {
    fn read(&self, addr: u64, dst: &mut [u8]) -> bool {
        if addr == 0 {
            return false;
        }
        // SAFETY: firmware identity-maps the ACPI tables it advertises, and
        // `lib::acpi` bounds every length it asks for.
        unsafe {
            core::ptr::copy_nonoverlapping(addr as *const u8, dst.as_mut_ptr(), dst.len());
        }
        true
    }
}

/// Protection for the image page at `rva`, from the section that holds it.
/// Enforces W^X by rejecting any kernel PE page marked both writable and
/// executable.
fn page_prot(pe: &Pe<'_>, rva: u32) -> Result<Option<Prot>, &'static str> {
    let Some(flags) = pe.page_flags(rva) else {
        return Ok(None);
    };
    let write = flags & nk_lib::pe::SCN_MEM_WRITE != 0;
    let exec = flags & nk_lib::pe::SCN_MEM_EXECUTE != 0;
    if write && exec {
        return Err("kernel image has writable and executable section (W^X violation)");
    }
    Ok(Some(Prot {
        write,
        exec,
        user: false,
        cache: pt::Cache::Cached,
    }))
}

/// Hand the kernel the contents of a file as the boot module `name`.
fn add_module(
    boot: &efi::Boot,
    info: &mut BootInfo,
    name: &str,
    data: &[u8],
) -> Result<(), &'static str> {
    if info.nmodules as usize == MAX_MODULES {
        return Err("too many boot files");
    }
    let mut module = Module::EMPTY;
    module.phys = data.as_ptr() as u64;
    module.size = data.len() as u64;
    module.set_name(name.as_bytes());
    info.modules[info.nmodules as usize] = module;
    info.nmodules += 1;
    println!(boot, "nkload: module {name} ({} bytes)", data.len());
    Ok(())
}

fn has_module_ci(info: &BootInfo, name: &str) -> bool {
    info.modules()
        .iter()
        .any(|m| m.name().eq_ignore_ascii_case(name.as_bytes()))
}

fn is_virtual_kernel_import(dll: &str) -> bool {
    let b = dll.as_bytes();
    dll.eq_ignore_ascii_case("ntoskrnl.exe")
        || dll.eq_ignore_ascii_case("hal.dll")
        || b.get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"api-ms-"))
        || b.get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"ext-ms-"))
}

fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Open a Windows-relative image path (`System32\drivers\foo.sys` or a bare
/// DLL name) below `prefix` (empty for the volume root) on the boot volume.
fn open_flat_image(root: &efi::File<'_>, prefix: &str, rel_or_name: &str) -> Option<&'static [u8]> {
    if rel_or_name.contains('\\') {
        let full = format!("{prefix}\\Windows\\{rel_or_name}");
        if let Some(f) = root.open(&full) {
            return f.read_all().map(|s| s as &[u8]);
        }
    }
    let leaf = basename(rel_or_name);
    for dir in ["\\Windows\\System32\\drivers", "\\Windows\\System32"] {
        let full = format!("{prefix}{dir}\\{leaf}");
        if let Some(f) = root.open(&full) {
            return f.read_all().map(|s| s as &[u8]);
        }
    }
    None
}

/// Flat-boot module loader: reads `<prefix>\Windows\System32\config\SYSTEM`,
/// enumerates `Start=0` boot-start drivers from the active control set, adds
/// `fastfat.sys` and `ntfs.sys` (boot-volume FS drivers, `Start=3` in Windows
/// hives), and loads the transitive PE import closure from
/// `<prefix>\Windows\...`. `prefix` is empty for a flat Windows volume and
/// [`BUNDLE_ROOT`] for a boot bundle.
fn load_flat_modules(
    boot: &efi::Boot,
    root: &efi::File<'_>,
    prefix: &str,
    hive_file: efi::File<'_>,
    info: &mut BootInfo,
) -> Result<(), &'static str> {
    let hive_bytes = hive_file
        .read_all()
        .ok_or("cannot read \\Windows\\System32\\config\\SYSTEM")?;
    add_module(boot, info, HIVE_MODULE, hive_bytes)?;
    info.flags |= BOOT_FLAG_FLAT;
    if info.is_winpe() {
        info.flags |= BOOT_FLAG_WINPE;
    }

    let regf = Regf::parse(hive_bytes).map_err(|_| "SYSTEM hive is not valid REGF")?;
    let mut queue: Vec<String> = Vec::new();
    regf.for_each_boot_start_driver(|_svc, rel_path| {
        queue.push(String::from(rel_path));
    })
    .map_err(|_| "cannot enumerate boot-start drivers from SYSTEM hive")?;
    // Boot volume FS drivers (`Start=3` in WinPE/Windows hives; winload always
    // preloads the boot volume's filesystem before ExitBootServices).
    queue.push(String::from("System32\\drivers\\fastfat.sys"));
    queue.push(String::from("System32\\drivers\\ntfs.sys"));

    let mut idx = 0usize;
    let mut loaded = 0usize;
    let mut seen: Vec<String> = Vec::new();
    while idx < queue.len() {
        let spec = queue[idx].clone();
        idx += 1;
        let leaf = basename(&spec);
        if leaf.is_empty()
            || is_virtual_kernel_import(leaf)
            || has_module_ci(info, leaf)
            || seen.iter().any(|s| s.eq_ignore_ascii_case(leaf))
        {
            continue;
        }
        seen.push(String::from(leaf));
        let Some(bytes) = open_flat_image(root, prefix, &spec) else {
            continue;
        };
        add_module(boot, info, leaf, bytes)?;
        loaded += 1;
        if let Ok(pe) = Pe::parse(bytes) {
            pe.for_each_import_dll(|dll| {
                if let Ok(name) = core::str::from_utf8(dll)
                    && !is_virtual_kernel_import(name)
                    && !has_module_ci(info, name)
                    && !seen.iter().any(|s| s.eq_ignore_ascii_case(name))
                    && !queue.iter().any(|q| basename(q).eq_ignore_ascii_case(name))
                    && queue.len() < MAX_MODULES * 4
                {
                    queue.push(String::from(name));
                }
            })
            .ok();
        }
    }
    println!(
        boot,
        "nkload: flat boot from '{prefix}\\' loaded {loaded} boot-start images (flags={:#x})",
        info.flags
    );
    Ok(())
}

/// Copy a `Vec<u8>` into permanent `EfiLoaderData` pages for handoff in `BootInfo`.
fn copy_to_pages(boot: &efi::Boot, data: &[u8]) -> Option<&'static [u8]> {
    let phys = boot.alloc_pages(data.len().div_ceil(4096).max(1))?;
    // SAFETY: `phys` is a freshly allocated unique buffer of at least `data.len()` bytes.
    let buf = unsafe { efi::page_slice(phys, data.len()) };
    buf.copy_from_slice(data);
    Some(buf)
}

/// Read a Windows-relative image path (`System32\drivers\foo.sys` or a bare
/// DLL name) from an in-memory WIM archive into permanent loader pages.
fn open_wim_image(
    boot: &efi::Boot,
    wim: &wim::Wim<'_>,
    rel_or_name: &str,
) -> Option<&'static [u8]> {
    if rel_or_name.contains('\\') {
        let full = format!("\\Windows\\{rel_or_name}");
        if let Ok(bytes) = wim.read_file(&full) {
            return copy_to_pages(boot, &bytes);
        }
    }
    let leaf = basename(rel_or_name);
    for dir in ["\\Windows\\System32\\drivers", "\\Windows\\System32"] {
        let full = format!("{dir}\\{leaf}");
        if let Ok(bytes) = wim.read_file(&full) {
            return copy_to_pages(boot, &bytes);
        }
    }
    None
}

/// Untouched `boot.wim` + `boot.sdi` RAM-disk boot loader:
/// 1. Reads `\boot\boot.sdi` and `\sources\boot.wim` into one contiguous
///    `EfiLoaderData` physical buffer and patches the `$SDI0001` `WIM` TOC size.
/// 2. Parses the untouched WIM in memory (`logic/wim`), extracts
///    `\Windows\System32\config\SYSTEM`, enumerates `Start=0` boot-start drivers
///    plus RAM-disk/NTFS/WIM filter drivers (`ramdisk.sys`, `ntfs.sys`,
///    `fltmgr.sys`, `wimfsf.sys`, `fbwf.sys`, `wimmount.sys`), and loads their
///    transitive PE import closure into `BootInfo::modules`.
fn load_wim_modules(
    boot: &efi::Boot,
    root: &efi::File<'_>,
    wim_file: efi::File<'_>,
    info: &mut BootInfo,
) -> Result<(), &'static str> {
    let wim_size = wim_file
        .size()
        .ok_or("cannot query \\sources\\boot.wim size")?;
    let sdi_file = root
        .open(SDI_PATH)
        .ok_or("cannot open \\boot\\boot.sdi for WIM ramdisk boot")?;
    const MAX_SDI_BYTES: usize = 64 * 1024 * 1024;
    let sdi_size = sdi_file
        .size()
        .ok_or("cannot query \\boot\\boot.sdi size")?;
    if sdi_size == 0 || sdi_size > MAX_SDI_BYTES {
        return Err("\\boot\\boot.sdi size is out of bounds");
    }
    let mut sdi_tmp = Vec::new();
    sdi_tmp
        .try_reserve_exact(sdi_size)
        .map_err(|_| "out of memory for \\boot\\boot.sdi")?;
    sdi_tmp.resize(sdi_size, 0);
    sdi_file
        .read_exact(&mut sdi_tmp)
        .ok_or("cannot read \\boot\\boot.sdi")?;
    let plan = wim::sdi::plan_sdi_wim(&sdi_tmp, wim_size as u64)
        .map_err(|_| "\\boot\\boot.sdi is not a valid SDI image")?;

    let total_usize = usize::try_from(plan.total_size)
        .map_err(|_| "SDI+WIM ramdisk image exceeds address space")?;
    let ramdisk_phys = boot
        .alloc_pages(total_usize.div_ceil(4096))
        .ok_or("out of memory for SDI+WIM ramdisk image")?;
    // SAFETY: `ramdisk_phys` is a freshly allocated unique buffer of `total_usize` bytes.
    let ramdisk_buf = unsafe { efi::page_slice(ramdisk_phys, total_usize) };
    let wim_off = usize_from_u64(plan.wim_offset);
    ramdisk_buf[..wim_off].copy_from_slice(&sdi_tmp[..wim_off]);
    drop(sdi_tmp);
    wim::sdi::patch_wim_size(&mut ramdisk_buf[..wim_off], plan.wim_size)
        .map_err(|_| "cannot patch SDI WIM TOC size")?;
    println!(
        boot,
        "nkload: reading \\sources\\boot.wim ({wim_size} bytes) into RAM disk at {ramdisk_phys:#x}+{wim_off:#x}"
    );
    wim_file
        .read_exact(&mut ramdisk_buf[wim_off..wim_off + wim_size])
        .ok_or("cannot read \\sources\\boot.wim into RAM disk")?;

    info.ramdisk = Ramdisk {
        phys: ramdisk_phys,
        size: plan.total_size,
        part_offset: plan.part_offset,
        part_size: plan.part_size,
        wim_offset: plan.wim_offset,
        wim_size: plan.wim_size,
    };
    info.flags |= BOOT_FLAG_FLAT | BOOT_FLAG_WINPE | BOOT_FLAG_RAMDISK;

    let wim = wim::Wim::parse(&ramdisk_buf[wim_off..wim_off + wim_size])
        .map_err(|_| "\\sources\\boot.wim is not a supported WIM archive")?;
    let hive_vec = wim
        .read_file(FLAT_HIVE_PATH)
        .map_err(|_| "cannot read \\Windows\\System32\\config\\SYSTEM from boot.wim")?;
    let hive_bytes = copy_to_pages(boot, &hive_vec).ok_or("out of memory for SYSTEM hive")?;
    drop(hive_vec);
    add_module(boot, info, HIVE_MODULE, hive_bytes)?;

    let regf = Regf::parse(hive_bytes).map_err(|_| "SYSTEM hive in boot.wim is not valid REGF")?;
    let mut queue: Vec<String> = Vec::new();
    regf.for_each_boot_start_driver(|_svc, rel_path| {
        queue.push(String::from(rel_path));
    })
    .map_err(|_| "cannot enumerate boot-start drivers from boot.wim SYSTEM hive")?;
    // Ensure RAM-disk, filesystem, and WIM filter drivers are preloaded even
    // when marked Start=3 in the hive.
    for extra in [
        "System32\\drivers\\ramdisk.sys",
        "System32\\drivers\\ntfs.sys",
        "System32\\drivers\\fastfat.sys",
        "System32\\drivers\\fltmgr.sys",
        "System32\\drivers\\wimfsf.sys",
        "System32\\drivers\\fbwf.sys",
        "System32\\drivers\\wimmount.sys",
    ] {
        queue.push(String::from(extra));
    }

    let mut idx = 0usize;
    let mut loaded = 0usize;
    let mut seen: Vec<String> = Vec::new();
    while idx < queue.len() {
        let spec = queue[idx].clone();
        idx += 1;
        let leaf = basename(&spec);
        if leaf.is_empty()
            || is_virtual_kernel_import(leaf)
            || has_module_ci(info, leaf)
            || seen.iter().any(|s| s.eq_ignore_ascii_case(leaf))
        {
            continue;
        }
        seen.push(String::from(leaf));
        let Some(bytes) = open_wim_image(boot, &wim, &spec) else {
            continue;
        };
        add_module(boot, info, leaf, bytes)?;
        loaded += 1;
        if let Ok(pe) = Pe::parse(bytes) {
            pe.for_each_import_dll(|dll| {
                if let Ok(name) = core::str::from_utf8(dll)
                    && !is_virtual_kernel_import(name)
                    && !has_module_ci(info, name)
                    && !seen.iter().any(|s| s.eq_ignore_ascii_case(name))
                    && !queue.iter().any(|q| basename(q).eq_ignore_ascii_case(name))
                    && queue.len() < MAX_MODULES * 4
                {
                    queue.push(String::from(name));
                }
            })
            .ok();
        }
    }
    println!(
        boot,
        "nkload: WIM ramdisk boot loaded {loaded} boot-start images (ramdisk={ramdisk_phys:#x}, total={:#x})",
        plan.total_size
    );
    Ok(())
}

/// Read every file in `\NK\drivers` as a boot module (plus `\NK\SYSTEM` and
/// `\NK\OVERLAY`), or, when `\NK\drivers` is absent, load a boot bundle
/// (`\NK\boot\Windows\System32\config\SYSTEM`) or auto-detect a flat
/// Windows/WinPE boot volume (`\Windows\System32\config\SYSTEM`), or
/// an untouched `\sources\boot.wim` + `\boot\boot.sdi` RAM-disk boot image.
fn load_modules(
    boot: &efi::Boot,
    root: &efi::File<'_>,
    info: &mut BootInfo,
) -> Result<(), &'static str> {
    let dir = root.open(DRIVER_DIR);
    if dir.is_none() && root.open(HIVE_PATH).is_none() {
        if let Some(bundle_hive) = root.open(&format!("{BUNDLE_ROOT}{FLAT_HIVE_PATH}")) {
            return load_flat_modules(boot, root, BUNDLE_ROOT, bundle_hive, info);
        }
        if let Some(flat_hive) = root.open(FLAT_HIVE_PATH) {
            return load_flat_modules(boot, root, "", flat_hive, info);
        }
        if let Some(wim_file) = root.open(WIM_PATH) {
            return load_wim_modules(boot, root, wim_file, info);
        }
    }
    for (path, module, unread) in [
        (HIVE_PATH, HIVE_MODULE, "cannot read \\NK\\SYSTEM"),
        (OVERLAY_PATH, OVERLAY_MODULE, "cannot read \\NK\\OVERLAY"),
    ] {
        if let Some(file) = root.open(path) {
            add_module(boot, info, module, file.read_all().ok_or(unread)?)?;
        }
    }
    let Some(dir) = dir else {
        return Ok(()); // no drivers is a valid configuration
    };
    let mut name = [0u8; MODULE_NAME_LEN];
    while let Some((len, is_dir)) = dir.next_entry(&mut name) {
        if is_dir {
            continue;
        }
        let name = core::str::from_utf8(&name[..len]).map_err(|_| "driver name is not ASCII")?;
        let data = dir
            .open(name)
            .and_then(|f| f.read_all())
            .ok_or("cannot read a boot driver")?;
        add_module(boot, info, name, data)?;
    }
    Ok(())
}

/// Build the kernel's page tables: direct map, kernel image, and on
/// architectures that need it a minimal identity map.
#[allow(clippy::too_many_arguments)]
fn build_tables(
    boot: &efi::Boot,
    arch: &arch::PtArch,
    pe: &Pe<'_>,
    image_phys: Pa,
    info: &BootInfo,
    info_phys: Pa,
    mmap_phys: Pa,
    map: &[u8],
    desc_size: usize,
) -> Result<Pa, &'static str> {
    let mut t = Tables(boot);
    // Place the root page table below 4 GiB so x86-64 AP bootstrap can load
    // CR3 in 32-bit protected mode even on >4 GiB machines (BOOT-1).
    let root = boot
        .alloc_pages_below(1, u64::from(u32::MAX))
        .map(Pa::new)
        .or_else(|| t.alloc_table())
        .ok_or("out of memory for page tables")?;
    let top = arch::map_top(ram_top(map, desc_size))
        .checked_next_multiple_of(BLOCK_2M)
        .ok_or("physical memory map overflows 2 MiB alignment")?;
    let fail = |_| "cannot build page tables";

    // The direct map (BOOT-3): 2 MiB cached RW where the entire block is
    // cacheable RAM, 2 MiB device/uncached where no cacheable RAM lies, and
    // 4 KiB pages for mixed blocks so Reserved/NVS/Unusable ranges are never
    // mapped cached RW.
    for block in (0..top).step_by(usize_from_u64(BLOCK_2M)) {
        let block_pa = Pa::new(block);
        match block_ram_kind(map, desc_size, block, BLOCK_2M) {
            BlockRam::AllRam => {
                pt::map(&mut t, arch, root, HHDM_BASE + block, block_pa, 1, Prot::RW)
                    .map_err(fail)?;
            }
            BlockRam::AllFirmwareMem => {
                pt::map(&mut t, arch, root, HHDM_BASE + block, block_pa, 1, Prot::WC)
                    .map_err(fail)?;
            }
            BlockRam::NoRam => {
                pt::map(
                    &mut t,
                    arch,
                    root,
                    HHDM_BASE + block,
                    block_pa,
                    1,
                    Prot::DEVICE,
                )
                .map_err(fail)?;
            }
            BlockRam::Mixed => {
                for page in (block..block + BLOCK_2M).step_by(4096) {
                    let prot = match page_ram_kind(map, desc_size, page) {
                        BlockRam::AllRam => Prot::RW,
                        // Normal Non-Cacheable on arm64: avoids speculative WB
                        // cache fills while permitting unaligned firmware/ACPI
                        // table reads without alignment faults.
                        BlockRam::AllFirmwareMem => Prot::WC,
                        BlockRam::NoRam | BlockRam::Mixed => Prot::DEVICE,
                    };
                    pt::map(&mut t, arch, root, HHDM_BASE + page, Pa::new(page), 0, prot)
                        .map_err(fail)?;
                }
            }
        }
    }

    // The identity map holds only what must run or be reached at its
    // physical address: firmware runtime regions (for ResetSystem and
    // friends) and this loader's own code, which is still executing when
    // the tables are switched. Everything else in the low half, including
    // page zero, stays unmapped.
    if arch::NEEDS_IDENTITY_MAP {
        for r in regions(map, desc_size) {
            let prot = match r.firmware_use() {
                Some(FirmwareUse::LoaderCode) => Prot::RX,
                // Runtime driver images mix code and writable data.
                Some(FirmwareUse::RuntimeCode) => Prot::RWX,
                Some(FirmwareUse::RuntimeData) => Prot::RW,
                Some(FirmwareUse::RuntimeMmio) => Prot::DEVICE,
                None => continue,
            };
            let len = r
                .pages
                .checked_mul(4096)
                .ok_or("firmware memory region length overflow")?;
            pt::map_range(&mut t, arch, root, r.phys, Pa::new(r.phys), len, 0, prot)
                .map_err(fail)?;
        }
    }

    if pe.headers().section_alignment < 4096 {
        return Err("kernel sections are not page aligned");
    }
    let protect_direct_ro =
        |t: &mut Tables<'_>, start_pa: u64, pages: usize| -> Result<(), &'static str> {
            for page in 0..pages {
                let va = HHDM_BASE + start_pa + (page as u64) * 4096;
                if pt::set_page_writable(t, arch, root, va, false, || {})
                    .map_err(fail)?
                    .is_none()
                {
                    return Err("direct-map page is unmapped");
                }
            }
            Ok(())
        };
    for rva in (0..pe.headers().size_of_image).step_by(4096) {
        if let Some(prot) = page_prot(pe, rva)? {
            let va = KERNEL_BASE + u64::from(rva);
            let pa = Pa::new(image_phys.raw() + u64::from(rva));
            pt::map(&mut t, arch, root, va, pa, 0, prot).map_err(fail)?;
            // Eliminate writable direct-map aliases of non-writable kernel
            // sections (.text, .rodata, PE headers, .pdata) from boot.
            if !prot.write {
                protect_direct_ro(&mut t, pa.raw(), 1)?;
            }
        }
    }
    // Mark BootInfo, the final UEFI memory-map snapshot, and all immutable
    // boot-module backing pages RO+NX in the direct map. `exit_and_enter`
    // writes `BootInfo` and `mmap` through the UEFI identity map before
    // loading `root`, and `info.ramdisk` / `info.entropy` stay RW+NX here
    // (`entropy` is marked RO+NX once wiped by `executive::entropy`).
    protect_direct_ro(
        &mut t,
        info_phys.raw(),
        size_of::<BootInfo>().div_ceil(4096),
    )?;
    protect_direct_ro(&mut t, mmap_phys.raw(), MMAP_PAGES)?;
    for module in info.modules() {
        let pages = usize_from_u64(module.size.div_ceil(4096));
        protect_direct_ro(&mut t, module.phys, pages)?;
    }
    if info.secure_boot.db_size != 0 {
        let pages = usize_from_u64(info.secure_boot.db_size.div_ceil(4096));
        protect_direct_ro(&mut t, info.secure_boot.db_phys, pages)?;
    }
    if info.secure_boot.dbx_size != 0 {
        let pages = usize_from_u64(info.secure_boot.dbx_size.div_ceil(4096));
        protect_direct_ro(&mut t, info.secure_boot.dbx_phys, pages)?;
    }
    Ok(root)
}

fn serial(boot: &efi::Boot) -> Serial {
    let mut spcr_buf = [0u8; 256];
    let spcr = nk_lib::acpi::find_table(&Identity, boot.rsdp(), b"SPCR").and_then(|t| {
        if t.len > spcr_buf.len()
            || !<Identity as nk_lib::acpi::PhysMem>::read(&Identity, t.addr, &mut spcr_buf[..t.len])
        {
            return None;
        }
        nk_lib::acpi::spcr(&spcr_buf[..t.len])
    });
    spcr.and_then(|s| Serial::from_spcr(s.mmio, s.interface, s.address))
        .unwrap_or(arch::DEFAULT_SERIAL)
}

/// Everything prepared while UEFI boot services are active; once
/// `exit_boot_services` succeeds, no fallible operations remain.
struct Prepared {
    info: BootInfo,
    info_phys: Pa,
    mmap: &'static mut [u8],
    root: Pa,
    entry: u64,
    stack_top: u64,
}

fn prepare(boot: &efi::Boot, image: efi::Handle) -> Result<Prepared, &'static str> {
    // Where the loader's time begins, for the time source.
    let started = arch::cycles();
    let root_dir = boot
        .boot_volume(image)
        .ok_or("cannot open the boot volume")?;
    let secure_boot = boot.read_secure_boot();
    if secure_boot.is_capable() {
        println!(
            boot,
            "nkload: secure boot enabled={} setup={} db={}B dbx={}B",
            secure_boot.secure_boot,
            secure_boot.setup_mode,
            secure_boot.db_size,
            secure_boot.dbx_size,
        );
    }
    let file = root_dir
        .open(KERNEL_PATH)
        .and_then(|f| f.read_all())
        .ok_or("cannot read \\NK\\nkkrnl.exe")?;
    if secure_boot.is_enabled() {
        if secure_boot.dbx_failed != 0 {
            return Err("Secure Boot: UEFI dbx capture failed");
        }
        let uefi_db: &[u8] = if secure_boot.db_phys != 0 && secure_boot.db_size != 0 {
            // SAFETY: `db_phys..db_phys + db_size` is an immutable `alloc_pages` buffer.
            unsafe { efi::page_bytes(secure_boot.db_phys, usize_from_u64(secure_boot.db_size)) }
        } else {
            &[]
        };
        let uefi_dbx: &[u8] = if secure_boot.dbx_phys != 0 && secure_boot.dbx_size != 0 {
            // SAFETY: `dbx_phys..dbx_phys + dbx_size` is an immutable `alloc_pages` buffer.
            unsafe { efi::page_bytes(secure_boot.dbx_phys, usize_from_u64(secure_boot.dbx_size)) }
        } else {
            &[]
        };
        let store = nk_lib::security::ci::TrustStore {
            builtin_roots: &[],
            uefi_db,
            uefi_dbx,
        };
        match nk_lib::security::ci::verify_pe_image(
            file,
            &store,
            nk_lib::security::ci::CiPolicy::UefiSecureBoot,
        ) {
            Ok(v) => {
                println!(
                    boot,
                    "nkload: Secure Boot verified \\NK\\nkkrnl.exe ({:?})", v.by
                );
            }
            Err(err) => {
                println!(
                    boot,
                    "nkload: Secure Boot rejected \\NK\\nkkrnl.exe: {err:?}"
                );
                return Err("Secure Boot: \\NK\\nkkrnl.exe failed signature verification");
            }
        }
    }
    let pe = Pe::parse(file).map_err(|_| "kernel is not a PE32+ image")?;
    pe.check_machine(arch::MACHINE)
        .map_err(|_| "kernel is built for another machine")?;
    let h = pe.headers();

    let size = h.size_of_image as usize;
    let image_phys = boot
        .alloc_pages(size.div_ceil(4096))
        .ok_or("out of memory for the kernel")?;
    // SAFETY: `image_phys` is a freshly allocated unique buffer of `size` bytes.
    let mapped = unsafe { efi::page_slice(image_phys, size) };
    pe.map_into(mapped)
        .map_err(|_| "cannot map the kernel image")?;
    nk_lib::pe::relocate(mapped, &h, KERNEL_BASE).map_err(|_| "cannot relocate the kernel")?;
    println!(
        boot,
        "nkload: kernel {size:#x} bytes at {image_phys:#x} -> {KERNEL_BASE:#x}"
    );

    let info_phys = Pa::new(
        boot.alloc_pages(size_of::<BootInfo>().div_ceil(4096))
            .ok_or("out of memory")?,
    );
    let stack = boot.alloc_pages(STACK_PAGES).ok_or("out of memory")?;
    let stack_top = HHDM_BASE
        + stack_top_in(stack, (STACK_PAGES * 4096) as u64).ok_or("no room for the boot stack")?;
    let mmap_phys = boot.alloc_pages(MMAP_PAGES).ok_or("out of memory")?;
    // SAFETY: `mmap_phys` is a freshly allocated unique buffer of `MMAP_PAGES * 4096` bytes.
    let mmap = unsafe { efi::page_slice(mmap_phys, MMAP_PAGES * 4096) };

    let mut info = BootInfo::new();
    info.kernel_phys = image_phys;
    info.kernel_size = size as u64;
    info.rsdp = boot.rsdp();
    info.boot_time = boot
        .time()
        .and_then(|[y, mo, d, h, mi, s]| windows_time(y, mo, d, h, mi, s))
        .unwrap_or(0);
    info.efi_runtime = boot.runtime() as u64;
    info.serial = serial(boot);
    PANIC_SERIAL_KIND.store(info.serial.kind, Ordering::Release);
    PANIC_SERIAL_BASE.store(info.serial.base, Ordering::Release);
    if let Some(part) = boot.find_system_partition(image) {
        info.system_partition = part;
        println!(
            boot,
            "nkload: EFI system partition #{} (type {}, lba {})",
            part.number,
            part.sig_type,
            part.start_lba
        );
    }
    if let Some(part) = boot.find_windows_partition() {
        info.windows_partition = part;
        println!(
            boot,
            "nkload: Windows partition #{} (type {}, lba {})",
            part.number,
            part.sig_type,
            part.start_lba
        );
    }
    if let Some(fb) = boot.find_framebuffer() {
        info.framebuffer = fb;
        println!(
            boot,
            "nkload: gop {}x{} stride={} fmt={} phys={:#x} size={:#x}",
            fb.width,
            fb.height,
            fb.stride,
            fb.format,
            fb.phys,
            fb.size
        );
    }
    info.secure_boot = secure_boot;
    if secure_boot.is_enabled() {
        if root_dir.open(CMDLINE_PATH).is_some() {
            println!(
                boot,
                "nkload: Secure Boot active; ignoring unsigned \\NK\\cmdline.txt"
            );
        }
    } else if let Some(file) = root_dir.open(CMDLINE_PATH) {
        let text = file.read_all().ok_or("cannot read \\NK\\cmdline.txt")?;
        info.set_cmdline(text.trim_ascii())?;
        println!(boot, "nkload: command line: {}", info.cmdline());
    }
    load_modules(boot, &root_dir, &mut info)?;
    let hive = info
        .modules()
        .iter()
        .find(|m| m.name() == HIVE_MODULE.as_bytes())
        .map(|m| {
            // SAFETY: module buffer came from `alloc_pages` and is read-only here.
            unsafe { efi::page_bytes(m.phys, usize_from_u64(m.size)) }
        });
    let mut oem0_buf = [0u8; 256];
    let oem0 = nk_lib::acpi::find_table(&Identity, info.rsdp, b"OEM0").and_then(|t| {
        if t.len > oem0_buf.len()
            || !<Identity as nk_lib::acpi::PhysMem>::read(&Identity, t.addr, &mut oem0_buf[..t.len])
        {
            return None;
        }
        Some(&oem0_buf[..t.len])
    });
    info.entropy = entropy::gather(boot, hive, oem0, started)?;
    drop(root_dir);

    let pt_arch = arch::pt_arch(&mut info)?;
    let (len, desc_size, _) = boot.memory_map(mmap).ok_or("cannot read the memory map")?;
    let root = build_tables(
        boot,
        &pt_arch,
        &pe,
        Pa::new(image_phys),
        &info,
        info_phys,
        Pa::new(mmap_phys),
        &mmap[..len],
        desc_size,
    )?;
    println!(boot, "nkload: starting kernel");

    Ok(Prepared {
        info,
        info_phys,
        mmap,
        root,
        entry: KERNEL_BASE + u64::from(h.entry_rva),
        stack_top,
    })
}

fn exit_and_enter(
    mut boot: efi::Boot,
    image: efi::Handle,
    mut prep: Prepared,
) -> Result<core::convert::Infallible, (efi::Boot, &'static str)> {
    // Nothing may allocate or print from here: either would change the
    // memory map and invalidate the key. One retry, as the UEFI
    // specification allows for a map that changed during the first call.
    for _ in 0..2 {
        let Some((len, desc_size, key)) = boot.memory_map(prep.mmap) else {
            return Err((boot, "cannot read the memory map"));
        };
        match boot.exit_boot_services(image, key) {
            Ok(_runtime) => {
                prep.info.mmap_phys = prep.mmap.as_ptr() as u64;
                prep.info.mmap_len = len as u64;
                prep.info.mmap_desc_size = desc_size as u64;
                // SAFETY: `info_phys` is a fresh allocation large enough for BootInfo.
                unsafe { (prep.info_phys.raw() as *mut BootInfo).write(prep.info) };
                // SAFETY: boot services are gone; `root` maps the kernel image,
                // the direct map holding the stack and BootInfo, and (where the
                // architecture needs it) the identity range this code runs from.
                unsafe {
                    arch::enter(
                        prep.root,
                        prep.entry,
                        prep.stack_top,
                        HHDM_BASE + prep.info_phys.raw(),
                    )
                }
            }
            Err(returned) => boot = returned,
        }
    }
    Err((boot, "ExitBootServices failed"))
}

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main(image: efi::Handle, st: *mut efi::SystemTable) -> efi::Status {
    // SAFETY: firmware passes its system table to the image entry point.
    let boot = unsafe { efi::init(st) };
    println!(
        &boot,
        "nkload: NK loader {} ({})",
        env!("CARGO_PKG_VERSION"),
        arch::NAME
    );
    let (boot, why) = match prepare(&boot, image) {
        Ok(prep) => match exit_and_enter(boot, image, prep) {
            Err(pair) => pair,
        },
        Err(why) => (boot, why),
    };
    // The boot test reads this line; then power off rather than hang.
    println!(&boot, "NK-TEST boot:FAIL nkload: {why}");
    efi::shutdown()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    if !efi::write_panic_console(format_args!("NK-TEST boot:FAIL nkload PANIC: {info}\n")) {
        struct UartPanic(Serial);
        impl fmt::Write for UartPanic {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                arch::panic_uart_write(self.0, s);
                Ok(())
            }
        }
        let serial = Serial::new(
            PANIC_SERIAL_KIND.load(Ordering::Acquire),
            PANIC_SERIAL_BASE.load(Ordering::Acquire),
        );
        fmt::Write::write_fmt(
            &mut UartPanic(serial),
            format_args!("NK-TEST boot:FAIL nkload PANIC: {info}\n"),
        )
        .ok();
    }
    efi::shutdown()
}
