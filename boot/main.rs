//! nkload: NK's UEFI loader.
//!
//! Stands where Windows has `bootmgfw.efi` and `winload.efi`: firmware
//! starts it from the EFI system partition, it reads the kernel and the
//! boot drivers from `\NK`, maps the kernel, leaves boot services and
//! jumps. What it hands over is described in `nk-bootinfo`.

#![no_std]
#![no_main]

extern crate alloc;

#[cfg_attr(target_arch = "x86_64", path = "arch/x86_64.rs")]
#[cfg_attr(target_arch = "aarch64", path = "arch/aarch64.rs")]
mod arch;
mod efi;
mod entropy;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use nk_bootinfo::{
    BOOT_FLAG_FLAT, BOOT_FLAG_RAMDISK, BOOT_FLAG_WINPE, BlockRam, BootInfo, FirmwareUse, HHDM_BASE,
    HIVE_MODULE, KERNEL_BASE, KERNEL_STACK_SIZE, MAX_MODULES, MODULE_NAME_LEN, Module,
    OVERLAY_MODULE, Ramdisk, Serial, block_ram_kind, has_firmware_mem, has_ram, ram_top, regions,
    stack_top_in, windows_time,
};
use nk_cm::regf::Regf;
use nk_mm::pt::{self, Prot, TableMem};
use nk_pe::Pe;

#[global_allocator]
static POOL: efi::Pool = efi::Pool;

const KERNEL_PATH: &str = "\\NK\\nkkrnl.exe";
const DRIVER_DIR: &str = "\\NK\\drivers";
/// Optional: the SYSTEM registry hive, handed over as one more module.
const HIVE_PATH: &str = "\\NK\\SYSTEM";
const OVERLAY_PATH: &str = "\\NK\\OVERLAY";
/// Flat-boot Windows/WinPE SYSTEM hive path on the boot volume.
const FLAT_HIVE_PATH: &str = "\\Windows\\System32\\config\\SYSTEM";
/// Untouched WinPE/Setup WIM image and System Deployment Image paths.
const WIM_PATH: &str = "\\sources\\boot.wim";
const SDI_PATH: &str = "\\boot\\boot.sdi";
/// Optional: one line of `key=value` words for the kernel.
const CMDLINE_PATH: &str = "\\NK\\cmdline.txt";
/// Room for one kernel stack at the alignment the kernel requires.
const STACK_PAGES: usize = 3 * (KERNEL_STACK_SIZE as usize) / 4096;
/// Room for the final memory map; firmware maps are a few KiB.
const MMAP_PAGES: usize = 16;
const BLOCK_2M: u64 = 2 << 20;

/// Page tables in firmware-allocated pages, reached by physical address
/// (firmware identity-maps RAM).
struct Tables;

impl TableMem for Tables {
    fn alloc_table(&mut self) -> Option<u64> {
        efi::alloc_pages(1)
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        // SAFETY: `table` came from `alloc_table`: a live, identity-mapped
        // page of 512 entries; `index` is below 512.
        unsafe { (table as *const u64).add(index).read() }
    }

    fn write(&mut self, table: u64, index: usize, entry: u64) {
        // SAFETY: as in `read`; nothing else references table pages.
        unsafe { (table as *mut u64).add(index).write(entry) }
    }
}

struct Identity;

impl nk_acpi::PhysMem for Identity {
    fn read(&self, addr: u64, dst: &mut [u8]) -> bool {
        if addr == 0 {
            return false;
        }
        // SAFETY: firmware identity-maps the ACPI tables it advertises, and
        // nk-acpi bounds every length it asks for.
        unsafe {
            core::ptr::copy_nonoverlapping(addr as *const u8, dst.as_mut_ptr(), dst.len());
        }
        true
    }
}

/// Protection for the image page at `rva`, from the section that holds it.
fn page_prot(pe: &Pe<'_>, rva: u32) -> Option<Prot> {
    let flags = pe.page_flags(rva)?;
    Some(Prot {
        write: flags & nk_pe::SCN_MEM_WRITE != 0,
        exec: flags & nk_pe::SCN_MEM_EXECUTE != 0,
        user: false,
        cache: pt::Cache::Cached,
    })
}

/// Hand the kernel the contents of a file as the boot module `name`.
fn add_module(info: &mut BootInfo, name: &str, data: &[u8]) -> Result<(), &'static str> {
    if info.nmodules as usize == MAX_MODULES {
        return Err("too many boot files");
    }
    let mut module = Module::EMPTY;
    module.phys = data.as_ptr() as u64;
    module.size = data.len() as u64;
    module.set_name(name.as_bytes());
    info.modules[info.nmodules as usize] = module;
    info.nmodules += 1;
    println!("nkload: module {name} ({} bytes)", data.len());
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
/// DLL name) on the flat-boot volume.
fn open_flat_image(root: &efi::File, rel_or_name: &str) -> Option<&'static [u8]> {
    if rel_or_name.contains('\\') {
        let full = format!("\\Windows\\{rel_or_name}");
        if let Some(f) = root.open(&full) {
            return f.read_all().map(|s| s as &[u8]);
        }
    }
    let leaf = basename(rel_or_name);
    for dir in ["\\Windows\\System32\\drivers", "\\Windows\\System32"] {
        let full = format!("{dir}\\{leaf}");
        if let Some(f) = root.open(&full) {
            return f.read_all().map(|s| s as &[u8]);
        }
    }
    None
}

/// Flat-boot module loader: reads `\Windows\System32\config\SYSTEM`, enumerates
/// `Start=0` boot-start drivers from the active control set, adds `fastfat.sys`
/// (the boot volume's FS driver, which is `Start=3` in WinPE hives), and loads
/// the transitive PE import closure from `\Windows\...`.
fn load_flat_modules(
    root: &efi::File,
    hive_file: efi::File,
    info: &mut BootInfo,
) -> Result<(), &'static str> {
    let hive_bytes = hive_file
        .read_all()
        .ok_or("cannot read \\Windows\\System32\\config\\SYSTEM")?;
    add_module(info, HIVE_MODULE, hive_bytes)?;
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
    while idx < queue.len() {
        let spec = queue[idx].clone();
        idx += 1;
        let leaf = basename(&spec);
        if leaf.is_empty() || is_virtual_kernel_import(leaf) || has_module_ci(info, leaf) {
            continue;
        }
        let Some(bytes) = open_flat_image(root, &spec) else {
            continue;
        };
        add_module(info, leaf, bytes)?;
        loaded += 1;
        if let Ok(pe) = Pe::parse(bytes) {
            let _ = pe.for_each_import_dll(|dll| {
                if let Ok(name) = core::str::from_utf8(dll)
                    && !is_virtual_kernel_import(name)
                    && !has_module_ci(info, name)
                {
                    queue.push(String::from(name));
                }
            });
        }
    }
    println!(
        "nkload: flat boot loaded {loaded} boot-start images (flags={:#x})",
        info.flags
    );
    Ok(())
}

/// Copy a `Vec<u8>` into permanent `EfiLoaderData` pages for handoff in `BootInfo`.
fn copy_to_pages(data: &[u8]) -> Option<&'static [u8]> {
    let phys = efi::alloc_pages(data.len().div_ceil(4096).max(1))?;
    // SAFETY: `phys` is a freshly allocated unique buffer of at least `data.len()` bytes.
    let buf = unsafe { efi::page_slice(phys, data.len()) };
    buf.copy_from_slice(data);
    Some(buf)
}

/// Read a Windows-relative image path (`System32\drivers\foo.sys` or a bare
/// DLL name) from an in-memory WIM archive into permanent loader pages.
fn open_wim_image(wim: &nk_wim::Wim<'_>, rel_or_name: &str) -> Option<&'static [u8]> {
    if rel_or_name.contains('\\') {
        let full = format!("\\Windows\\{rel_or_name}");
        if let Ok(bytes) = wim.read_file(&full) {
            return copy_to_pages(&bytes);
        }
    }
    let leaf = basename(rel_or_name);
    for dir in ["\\Windows\\System32\\drivers", "\\Windows\\System32"] {
        let full = format!("{dir}\\{leaf}");
        if let Ok(bytes) = wim.read_file(&full) {
            return copy_to_pages(&bytes);
        }
    }
    None
}

/// Untouched `boot.wim` + `boot.sdi` RAM-disk boot loader:
/// 1. Reads `\boot\boot.sdi` and `\sources\boot.wim` into one contiguous
///    `EfiLoaderData` physical buffer and patches the `$SDI0001` `WIM` TOC size.
/// 2. Parses the untouched WIM in memory (`nk-wim`), extracts
///    `\Windows\System32\config\SYSTEM`, enumerates `Start=0` boot-start drivers
///    plus RAM-disk/NTFS/WIM filter drivers (`ramdisk.sys`, `ntfs.sys`,
///    `fltmgr.sys`, `wimfsf.sys`, `fbwf.sys`, `wimmount.sys`), and loads their
///    transitive PE import closure into `BootInfo::modules`.
fn load_wim_modules(
    root: &efi::File,
    wim_file: efi::File,
    info: &mut BootInfo,
) -> Result<(), &'static str> {
    let wim_size = wim_file
        .size()
        .ok_or("cannot query \\sources\\boot.wim size")?;
    let sdi_file = root
        .open(SDI_PATH)
        .ok_or("cannot open \\boot\\boot.sdi for WIM ramdisk boot")?;
    let sdi_size = sdi_file
        .size()
        .ok_or("cannot query \\boot\\boot.sdi size")?;
    let mut sdi_tmp = alloc::vec![0u8; sdi_size];
    sdi_file
        .read_exact(&mut sdi_tmp)
        .ok_or("cannot read \\boot\\boot.sdi")?;
    let plan = nk_wim::sdi::plan_sdi_wim(&sdi_tmp, wim_size as u64)
        .map_err(|_| "\\boot\\boot.sdi is not a valid SDI image")?;

    let total_usize = usize::try_from(plan.total_size)
        .map_err(|_| "SDI+WIM ramdisk image exceeds address space")?;
    let ramdisk_phys = efi::alloc_pages(total_usize.div_ceil(4096))
        .ok_or("out of memory for SDI+WIM ramdisk image")?;
    // SAFETY: `ramdisk_phys` is a freshly allocated unique buffer of `total_usize` bytes.
    let ramdisk_buf = unsafe { efi::page_slice(ramdisk_phys, total_usize) };
    let wim_off = plan.wim_offset as usize;
    ramdisk_buf[..wim_off].copy_from_slice(&sdi_tmp[..wim_off]);
    drop(sdi_tmp);
    nk_wim::sdi::patch_wim_size(&mut ramdisk_buf[..wim_off], plan.wim_size)
        .map_err(|_| "cannot patch SDI WIM TOC size")?;
    println!(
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

    let wim = nk_wim::Wim::parse(&ramdisk_buf[wim_off..wim_off + wim_size])
        .map_err(|_| "\\sources\\boot.wim is not a supported WIM archive")?;
    let hive_vec = wim
        .read_file(FLAT_HIVE_PATH)
        .map_err(|_| "cannot read \\Windows\\System32\\config\\SYSTEM from boot.wim")?;
    let hive_bytes = copy_to_pages(&hive_vec).ok_or("out of memory for SYSTEM hive")?;
    drop(hive_vec);
    add_module(info, HIVE_MODULE, hive_bytes)?;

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
    while idx < queue.len() {
        let spec = queue[idx].clone();
        idx += 1;
        let leaf = basename(&spec);
        if leaf.is_empty() || is_virtual_kernel_import(leaf) || has_module_ci(info, leaf) {
            continue;
        }
        let Some(bytes) = open_wim_image(&wim, &spec) else {
            continue;
        };
        add_module(info, leaf, bytes)?;
        loaded += 1;
        if let Ok(pe) = Pe::parse(bytes) {
            let _ = pe.for_each_import_dll(|dll| {
                if let Ok(name) = core::str::from_utf8(dll)
                    && !is_virtual_kernel_import(name)
                    && !has_module_ci(info, name)
                {
                    queue.push(String::from(name));
                }
            });
        }
    }
    println!(
        "nkload: WIM ramdisk boot loaded {loaded} boot-start images (ramdisk={ramdisk_phys:#x}, total={:#x})",
        plan.total_size
    );
    Ok(())
}

/// Read every file in `\NK\drivers` as a boot module (plus `\NK\SYSTEM` and
/// `\NK\OVERLAY`), or auto-detect a flat Windows/WinPE boot volume when
/// `\NK\drivers` is absent and `\Windows\System32\config\SYSTEM` exists, or
/// an untouched `\sources\boot.wim` + `\boot\boot.sdi` RAM-disk boot image.
fn load_modules(root: &efi::File, info: &mut BootInfo) -> Result<(), &'static str> {
    let dir = root.open(DRIVER_DIR);
    if dir.is_none() && root.open(HIVE_PATH).is_none() {
        if let Some(flat_hive) = root.open(FLAT_HIVE_PATH) {
            return load_flat_modules(root, flat_hive, info);
        }
        if let Some(wim_file) = root.open(WIM_PATH) {
            return load_wim_modules(root, wim_file, info);
        }
    }
    for (path, module, unread) in [
        (HIVE_PATH, HIVE_MODULE, "cannot read \\NK\\SYSTEM"),
        (OVERLAY_PATH, OVERLAY_MODULE, "cannot read \\NK\\OVERLAY"),
    ] {
        if let Some(file) = root.open(path) {
            add_module(info, module, file.read_all().ok_or(unread)?)?;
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
        add_module(info, name, data)?;
    }
    Ok(())
}

/// Build the kernel's page tables: direct map, kernel image, and on
/// architectures that need it a minimal identity map.
fn build_tables(
    arch: &arch::PtArch,
    pe: &Pe<'_>,
    image_phys: u64,
    map: &[u8],
    desc_size: usize,
) -> Result<u64, &'static str> {
    let mut t = Tables;
    // Place the root page table below 4 GiB so x86-64 AP bootstrap can load
    // CR3 in 32-bit protected mode even on >4 GiB machines (BOOT-1).
    let root = efi::alloc_pages_below(1, u64::from(u32::MAX))
        .or_else(|| t.alloc_table())
        .ok_or("out of memory for page tables")?;
    let top = arch::map_top(ram_top(map, desc_size)).next_multiple_of(BLOCK_2M);
    let fail = |_| "cannot build page tables";

    // The direct map (BOOT-3): 2 MiB cached RW where the entire block is
    // cacheable RAM, 2 MiB device/uncached where no cacheable RAM lies, and
    // 4 KiB pages for mixed blocks so Reserved/NVS/Unusable ranges are never
    // mapped cached RW.
    for block in (0..top).step_by(BLOCK_2M as usize) {
        match block_ram_kind(map, desc_size, block, BLOCK_2M) {
            BlockRam::AllRam => {
                pt::map(&mut t, arch, root, HHDM_BASE + block, block, 1, Prot::RW).map_err(fail)?;
            }
            BlockRam::AllFirmwareMem => {
                pt::map(&mut t, arch, root, HHDM_BASE + block, block, 1, Prot::WC).map_err(fail)?;
            }
            BlockRam::NoRam => {
                pt::map(
                    &mut t,
                    arch,
                    root,
                    HHDM_BASE + block,
                    block,
                    1,
                    Prot::DEVICE,
                )
                .map_err(fail)?;
            }
            BlockRam::Mixed => {
                for page in (block..block + BLOCK_2M).step_by(4096) {
                    let prot = if has_ram(map, desc_size, page, 4096) {
                        Prot::RW
                    } else if has_firmware_mem(map, desc_size, page, 4096) {
                        // Normal Non-Cacheable on arm64: avoids speculative WB
                        // cache fills while permitting unaligned firmware/ACPI
                        // table reads without alignment faults.
                        Prot::WC
                    } else {
                        Prot::DEVICE
                    };
                    pt::map(&mut t, arch, root, HHDM_BASE + page, page, 0, prot).map_err(fail)?;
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
            pt::map_range(&mut t, arch, root, r.phys, r.phys, r.pages * 4096, 0, prot)
                .map_err(fail)?;
        }
    }

    if pe.headers().section_alignment < 4096 {
        return Err("kernel sections are not page aligned");
    }
    for rva in (0..pe.headers().size_of_image).step_by(4096) {
        if let Some(prot) = page_prot(pe, rva) {
            let (va, pa) = (KERNEL_BASE + u64::from(rva), image_phys + u64::from(rva));
            pt::map(&mut t, arch, root, va, pa, 0, prot).map_err(fail)?;
        }
    }
    Ok(root)
}

fn serial() -> Serial {
    let mut spcr_buf = [0u8; 256];
    let spcr = nk_acpi::find_table(&Identity, efi::rsdp(), b"SPCR").and_then(|t| {
        if t.len > spcr_buf.len()
            || !<Identity as nk_acpi::PhysMem>::read(&Identity, t.addr, &mut spcr_buf[..t.len])
        {
            return None;
        }
        nk_acpi::spcr(&spcr_buf[..t.len])
    });
    spcr.and_then(|s| Serial::from_spcr(s.mmio, s.interface, s.address))
        .unwrap_or(arch::DEFAULT_SERIAL)
}

fn load(image: efi::Handle) -> Result<core::convert::Infallible, &'static str> {
    // Where the loader's time begins, for the time source.
    let started = arch::cycles();
    let root_dir = efi::File::boot_volume(image).ok_or("cannot open the boot volume")?;
    let file = root_dir
        .open(KERNEL_PATH)
        .and_then(|f| f.read_all())
        .ok_or("cannot read \\NK\\nkkrnl.exe")?;
    let pe = Pe::parse(file).map_err(|_| "kernel is not a PE32+ image")?;
    pe.check_machine(arch::MACHINE)
        .map_err(|_| "kernel is built for another machine")?;
    let h = pe.headers();

    let size = h.size_of_image as usize;
    let image_phys = efi::alloc_pages(size.div_ceil(4096)).ok_or("out of memory for the kernel")?;
    // SAFETY: `image_phys` is a freshly allocated unique buffer of `size` bytes.
    let mapped = unsafe { efi::page_slice(image_phys, size) };
    pe.map_into(mapped)
        .map_err(|_| "cannot map the kernel image")?;
    nk_pe::relocate(mapped, &h, KERNEL_BASE).map_err(|_| "cannot relocate the kernel")?;
    println!("nkload: kernel {size:#x} bytes at {image_phys:#x} -> {KERNEL_BASE:#x}");

    let info_phys =
        efi::alloc_pages(size_of::<BootInfo>().div_ceil(4096)).ok_or("out of memory")?;
    let stack = efi::alloc_pages(STACK_PAGES).ok_or("out of memory")?;
    let mmap_phys = efi::alloc_pages(MMAP_PAGES).ok_or("out of memory")?;
    // SAFETY: `mmap_phys` is a freshly allocated unique buffer of `MMAP_PAGES * 4096` bytes.
    let mmap = unsafe { efi::page_slice(mmap_phys, MMAP_PAGES * 4096) };

    let mut info = BootInfo::new();
    info.kernel_phys = image_phys;
    info.kernel_size = size as u64;
    info.rsdp = efi::rsdp();
    info.boot_time = efi::time()
        .and_then(|[y, mo, d, h, mi, s]| windows_time(y, mo, d, h, mi, s))
        .unwrap_or(0);
    info.efi_runtime = efi::runtime() as u64;
    info.serial = serial();
    if let Some(part) = efi::find_system_partition() {
        info.system_partition = part;
        println!(
            "nkload: system partition #{} (type {}, lba {})",
            part.number, part.sig_type, part.start_lba
        );
    }
    if let Some(fb) = efi::find_framebuffer() {
        info.framebuffer = fb;
        println!(
            "nkload: gop {}x{} stride={} fmt={} phys={:#x} size={:#x}",
            fb.width, fb.height, fb.stride, fb.format, fb.phys, fb.size
        );
    }
    if let Some(file) = root_dir.open(CMDLINE_PATH) {
        let text = file.read_all().ok_or("cannot read \\NK\\cmdline.txt")?;
        info.set_cmdline(text.trim_ascii())?;
        println!("nkload: command line: {}", info.cmdline());
    }
    load_modules(&root_dir, &mut info)?;
    let hive = info
        .modules()
        .iter()
        .find(|m| m.name() == HIVE_MODULE.as_bytes())
        .map(|m| {
            // SAFETY: module buffer came from `alloc_pages` and is read-only here.
            unsafe { efi::page_slice(m.phys, m.size as usize) as &[u8] }
        });
    let mut oem0_buf = [0u8; 256];
    let oem0 = nk_acpi::find_table(&Identity, info.rsdp, b"OEM0").and_then(|t| {
        if t.len > oem0_buf.len()
            || !<Identity as nk_acpi::PhysMem>::read(&Identity, t.addr, &mut oem0_buf[..t.len])
        {
            return None;
        }
        Some(&oem0_buf[..t.len])
    });
    info.entropy = entropy::gather(hive, oem0, started)?;
    drop(root_dir);

    let pt_arch = arch::pt_arch(&mut info)?;
    let (len, desc_size, _) = efi::memory_map(mmap).ok_or("cannot read the memory map")?;
    let root = build_tables(&pt_arch, &pe, image_phys, &mmap[..len], desc_size)?;
    println!("nkload: starting kernel");

    // Nothing may allocate or print from here: either would change the
    // memory map and invalidate the key. One retry, as the UEFI
    // specification allows for a map that changed during the first call.
    let mut left = None;
    for _ in 0..2 {
        let (len, desc_size, key) = efi::memory_map(mmap).ok_or("cannot read the memory map")?;
        if efi::exit_boot_services(image, key) {
            left = Some((len, desc_size));
            break;
        }
    }
    let (len, desc_size) = left.ok_or("ExitBootServices failed")?;
    info.mmap_phys = mmap.as_ptr() as u64;
    info.mmap_len = len as u64;
    info.mmap_desc_size = desc_size as u64;
    // SAFETY: `info_phys` is a fresh allocation large enough for BootInfo.
    unsafe { (info_phys as *mut BootInfo).write(info) };

    let entry = KERNEL_BASE + u64::from(h.entry_rva);
    let stack_top = HHDM_BASE
        + stack_top_in(stack, (STACK_PAGES * 4096) as u64).ok_or("no room for the boot stack")?;
    // SAFETY: boot services are gone; `root` maps the kernel image, the
    // direct map holding the stack and BootInfo, and (where the
    // architecture needs it) the identity range this code runs from.
    unsafe { arch::enter(root, entry, stack_top, HHDM_BASE + info_phys) }
}

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main(image: efi::Handle, st: *mut efi::SystemTable) -> efi::Status {
    // SAFETY: firmware passes its system table to the image entry point.
    unsafe { efi::init(st) };
    println!(
        "nkload: NK loader {} ({})",
        env!("CARGO_PKG_VERSION"),
        arch::NAME
    );
    let Err(why) = load(image);
    // The boot test reads this line; then power off rather than hang.
    println!("NK-TEST boot:FAIL nkload: {why}");
    efi::shutdown()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    println!("NK-TEST boot:FAIL nkload PANIC: {info}");
    efi::shutdown()
}
