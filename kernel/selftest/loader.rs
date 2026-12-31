//! The loader must refuse images it cannot run, and say why; and it
//! must know which image an address is in.

use super::resources;
use crate::io::{driver, file, service};
use crate::lib::bootinfo::BootInfo;
use crate::lib::pe::{PeError, SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE};
use crate::loader::{self, LoadError};
use crate::test::{Group, Report};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use nk_ntabi::io::{DRIVER_OBJECT, DRIVER_UNLOAD};

/// Load `file`, expecting a refusal that `expected` recognises, and
/// expecting the failed load to give back everything it allocated.
fn expect_refusal(
    r: &mut Report,
    name: &str,
    module_name: &str,
    expected: impl FnOnce(&LoadError) -> bool,
) {
    let Some(file) = loader::boot_file(module_name) else {
        return r.skip(name, format_args!("module {module_name} not provided"));
    };
    let before = resources();
    let verdict = match loader::load(module_name, file) {
        Err(ref e) if expected(e) => Ok(()),
        Err(ref e) => {
            kprintln!("ldr: {module_name}: {e:?}");
            Err("rejected for the wrong reason")
        }
        Ok(img) => {
            // SAFETY: image was unexpectedly loaded and never executed.
            unsafe { loader::unload(img) };
            Err("the image was loaded")
        }
    };
    match verdict {
        Ok(()) if resources() != before => {
            r.fail(name, format_args!("rejected, but leaked memory"))
        }
        Ok(()) => r.ok(name),
        Err(why) => r.fail(name, format_args!("{why}")),
    }
}

pub(super) static GROUP: Group = Group {
    names: &[
        "ldr.reject.wrong-machine",
        "ldr.reject.unresolved-import",
        "ldr.reject.missing-library",
        "ldr.reject.hardened-pe",
        "ldr.module.kernel",
        "ldr.import.kernel-names",
        "ldr.module.driver",
        "io.driver.unload-reentered",
        "io.driver.unload-open-file",
    ],
    run,
    manual: false,
};

/// The kernel's own image is in the table, under Windows' name for it,
/// with the function table its frames are walked by.
fn kernel_module() -> Result<(), &'static str> {
    let here = kernel_module as *const () as u64;
    let module = loader::module_containing(here).ok_or("the kernel's code is in no image")?;
    if module.name() != b"ntoskrnl.exe" {
        return Err("the kernel's image is not called ntoskrnl.exe");
    }
    if module.base != crate::lib::bootinfo::KERNEL_BASE {
        return Err("the kernel's image is not at the kernel's base");
    }
    if loader::module_containing(module.base + module.size).is_some_and(|m| m.base == module.base) {
        return Err("the kernel's image reaches past its end");
    }
    // The kernel's own frames are walked by its function table.
    if module.pdata.size == 0 {
        return Err("the kernel's image has no function table");
    }
    if u64::from(module.pdata.rva) + u64::from(module.pdata.size) > module.size {
        return Err("the kernel's function table lies outside its image");
    }
    Ok(())
}

/// A driver's image is in the table, by its file name, exactly while
/// the driver is loaded.
fn driver_module() -> Result<(), &'static str> {
    service::create("SIoctl", "sioctl.sys").map_err(|_| "no service key")?;
    let object = service::start("SIoctl").map_err(|_| "load failed")?;
    // SAFETY: a driver object the kernel just made; these two fields
    // are written once, before the driver's entry point runs.
    let (start, size) = unsafe {
        (
            (&raw const (*object).DriverStart).read() as u64,
            u64::from((&raw const (*object).DriverSize).read()),
        )
    };
    let header_pa =
        crate::memory::map::translate(start).ok_or("the driver's header page is not mapped")?;
    let header_direct = crate::memory::phys_to_virt(header_pa) as u64;
    let direct_ro_while_loaded = crate::memory::map::lookup_prot(header_direct)
        .is_some_and(|(_, prot)| !prot.write && !prot.exec);
    let verdict = match loader::module_containing(start + size - 1) {
        Some(m) if m.name() != b"sioctl.sys" => Err("the image has another name"),
        Some(m) if (m.base, m.size) != (start, size) => Err("the image has another range"),
        Some(_) if !direct_ro_while_loaded => {
            Err("loaded driver header direct-map alias is not RO+NX")
        }
        Some(_) => Ok(()),
        None => Err("the driver's code is in no image"),
    };
    service::stop("SIoctl")?;
    verdict?;
    if loader::module_containing(start).is_some() {
        return Err("the image is still listed after its driver was unloaded");
    }
    let direct_rw_after_unload = crate::memory::map::lookup_prot(header_direct)
        .is_some_and(|(_, prot)| prot.write && !prot.exec);
    if !direct_rw_after_unload {
        return Err("unloaded driver frame direct-map alias was not restored to RW+NX");
    }
    Ok(())
}

/// The unload routine of the driver being unloaded, and whether the
/// other driver was stopped and started while it was.
static ITS_UNLOAD: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static RESTARTED: AtomicBool = AtomicBool::new(false);

/// What another thread may do while a driver's unload routine runs:
/// unload the driver loaded before it, and load it again. Then the
/// driver's own routine.
///
/// # Safety
/// Called as the unload routine of the driver whose routine is in
/// `ITS_UNLOAD`.
unsafe extern "C" fn unload_meanwhile(driver: *mut DRIVER_OBJECT) {
    RESTARTED.store(
        service::stop("SIoctl").is_ok() && service::start("SIoctl").is_ok(),
        Ordering::Release,
    );
    // SAFETY: per the contract: the routine the driver set for itself.
    unsafe {
        let unload: DRIVER_UNLOAD = core::mem::transmute(ITS_UNLOAD.load(Ordering::Acquire));
        unload(driver);
    }
}

/// A driver's unload routine runs with no lock held, so other drivers
/// are loaded and unloaded meanwhile and the table of drivers changes.
/// The unload then removes its own driver's record and frees its own
/// driver's image, wherever the record has got to.
fn unload_reentered() -> Result<(), &'static str> {
    service::create("SIoctl", "sioctl.sys").map_err(|_| "no service key")?;
    service::create("cancel", "cancel.sys").map_err(|_| "no service key")?;
    service::start("SIoctl").map_err(|_| "load failed")?;
    let Ok(second) = service::start("cancel") else {
        service::stop("SIoctl")?;
        return Err("load failed");
    };
    RESTARTED.store(false, Ordering::Release);
    // SAFETY: a running driver's object; the field is the driver's to
    // set, and it set it in its entry point.
    unsafe {
        let Some(unload) = (&raw const (*second).DriverUnload).read().addr() else {
            return Err("the driver has no unload routine");
        };
        ITS_UNLOAD.store(unload as *mut (), Ordering::Release);
        (&raw mut (*second).DriverUnload)
            .write(crate::kcore::seh::DriverFn::some(unload_meanwhile));
    }
    let stopped = service::stop("cancel");
    if !RESTARTED.load(Ordering::Acquire) {
        return Err("another driver could not be unloaded and loaded during an unload routine");
    }
    if service::running("cancel") || !service::running("SIoctl") {
        return Err("unloading a driver took another driver's record and left its own");
    }
    stopped?;
    service::stop("SIoctl")
}

/// The names an import from the kernel may go by, and the one routine
/// imported by number.
fn kernel_names() -> Result<(), &'static str> {
    use crate::export::{resolve, resolve_ordinal};
    let routine = resolve(b"ntoskrnl.exe", b"KeSetEvent");
    if routine.is_none() || resolve(b"HAL.dll", b"KeSetEvent") != routine {
        return Err("the kernel and the HAL are not one table");
    }
    if resolve(b"ext-ms-win-ntos-ksr-l1-1-3.dll", b"KeSetEvent").is_some()
        || resolve(b"nosuch.sys", b"KeSetEvent").is_some()
    {
        return Err("a module that is not the kernel resolved to the kernel's table");
    }
    if !crate::export::is_extension_api_set(b"EXT-MS-win-ntos-ksr-l1-1-3.dll")
        || crate::export::is_extension_api_set(b"api-ms-win-core-apiquery-l1-1-0.dll")
        || crate::export::is_extension_api_set(b"ext.sys")
    {
        return Err("the names of extension API sets are not told from other modules'");
    }
    let by_number = [1, 2, 4].map(|number| resolve_ordinal(b"ntoskrnl.exe", number));
    let [first, second, fourth] = by_number;
    if by_number.contains(&None) || first == second || second == fourth || first == fourth {
        return Err("a routine imported by number was not bound to its own export");
    }
    // Microsoft's kernel exports the first three by number alone and does
    // not export the others, which it has for its own use or not at all
    // (`ledger/ntoskrnl.x86_64.txt`).
    for name in [
        &b"PsCaptureUserProcessParameters"[..],
        b"ZwCreateUserProcess",
        b"ExAllocateTimerInternal2",
        b"KeRemoveQueueApc",
        b"ZwFreezeTransactions",
        b"ZwReadFileScatter",
        b"ZwRenameTransactionManager",
        b"ZwRollforwardTransactionManager",
        b"ZwSetInformationTransactionManager",
        b"ZwSinglePhaseReject",
        b"ZwThawTransactions",
        b"ZwWriteFileGather",
    ] {
        if resolve(b"ntoskrnl.exe", name).is_some() {
            return Err("a name Microsoft's kernel does not export was found");
        }
    }
    if resolve_ordinal(b"ntoskrnl.exe", 5).is_some() || resolve_ordinal(b"nosuch.sys", 4).is_some()
    {
        return Err("a number NK does not know, or another module's, was bound");
    }
    Ok(())
}

/// Build a minimal valid native PE32+ image for the current architecture with
/// customizable `section_alignment`, `size_of_image`, and `.text` flags.
fn minimal_native_pe(section_alignment: u32, size_of_image: u32, text_flags: u32) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; 0x600];
    buf[..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    buf[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    buf[coff..coff + 2].copy_from_slice(&crate::lib::pe::MACHINE_NATIVE.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    buf[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // opt header size
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EntryPoint
    buf[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
    buf[opt + 32..opt + 36].copy_from_slice(&section_alignment.to_le_bytes());
    buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    buf[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
    buf[opt + 68..opt + 70].copy_from_slice(&1u16.to_le_bytes()); // IMAGE_SUBSYSTEM_NATIVE
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // Empty valid base-relocation block at RVA 0x1000 (size 8) so
    // `crate::lib::pe::relocate` can relocate the image to its allocated kernel
    // VA.
    let dir_reloc = opt + 112 + crate::lib::pe::DIR_BASERELOC * 8;
    buf[dir_reloc..dir_reloc + 4].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[dir_reloc + 4..dir_reloc + 8].copy_from_slice(&8u32.to_le_bytes());
    let sec = opt + 240;
    buf[sec..sec + 5].copy_from_slice(b".text");
    buf[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    buf[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes()); // PointerToRawData
    buf[sec + 36..sec + 40].copy_from_slice(&text_flags.to_le_bytes());
    // Base relocation block header: PageRVA=0, BlockSize=8 (zero entries).
    buf[0x404..0x408].copy_from_slice(&8u32.to_le_bytes());
    buf
}

/// Build a minimal valid native PE32+ image with `/ALIGN:128` sub-page
/// alignment where separate RX `.text` and RW `.data` sections share the same
/// 4 KiB page (like WDK drivers such as `e1g6032e.sys`).
fn minimal_subpage_pe() -> Vec<u8> {
    let mut buf = alloc::vec![0u8; 0x500];
    buf[..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    buf[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    buf[coff..coff + 2].copy_from_slice(&crate::lib::pe::MACHINE_NATIVE.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
    buf[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x300u32.to_le_bytes()); // EntryPoint in .text
    buf[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&0x80u32.to_le_bytes()); // SectionAlignment = 128
    buf[opt + 36..opt + 40].copy_from_slice(&0x80u32.to_le_bytes()); // FileAlignment = 128
    buf[opt + 56..opt + 60].copy_from_slice(&0x500u32.to_le_bytes()); // SizeOfImage
    buf[opt + 60..opt + 64].copy_from_slice(&0x300u32.to_le_bytes()); // SizeOfHeaders
    buf[opt + 68..opt + 70].copy_from_slice(&1u16.to_le_bytes()); // IMAGE_SUBSYSTEM_NATIVE
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let dir_reloc = opt + 112 + crate::lib::pe::DIR_BASERELOC * 8;
    buf[dir_reloc..dir_reloc + 4].copy_from_slice(&0x380u32.to_le_bytes());
    buf[dir_reloc + 4..dir_reloc + 8].copy_from_slice(&8u32.to_le_bytes());
    let sec0 = opt + 240;
    buf[sec0..sec0 + 5].copy_from_slice(b".text");
    buf[sec0 + 8..sec0 + 12].copy_from_slice(&0x80u32.to_le_bytes());
    buf[sec0 + 12..sec0 + 16].copy_from_slice(&0x300u32.to_le_bytes());
    buf[sec0 + 16..sec0 + 20].copy_from_slice(&0x80u32.to_le_bytes());
    buf[sec0 + 20..sec0 + 24].copy_from_slice(&0x300u32.to_le_bytes());
    buf[sec0 + 36..sec0 + 40].copy_from_slice(&(SCN_MEM_READ | SCN_MEM_EXECUTE).to_le_bytes());
    let sec1 = sec0 + 40;
    buf[sec1..sec1 + 5].copy_from_slice(b".data");
    buf[sec1 + 8..sec1 + 12].copy_from_slice(&0x80u32.to_le_bytes());
    buf[sec1 + 12..sec1 + 16].copy_from_slice(&0x380u32.to_le_bytes());
    buf[sec1 + 16..sec1 + 20].copy_from_slice(&0x80u32.to_le_bytes());
    buf[sec1 + 20..sec1 + 24].copy_from_slice(&0x380u32.to_le_bytes());
    buf[sec1 + 36..sec1 + 40].copy_from_slice(&(SCN_MEM_READ | SCN_MEM_WRITE).to_le_bytes());
    // Empty valid base-relocation block at RVA 0x380 (file offset 0x380).
    buf[0x384..0x388].copy_from_slice(&8u32.to_le_bytes());
    buf
}

/// Loader must reject oversized images (>256 MiB) and non-power-of-two
/// section alignments cleanly with zero leaks, while continuing to load valid
/// Windows 10 `/ALIGN:128` sub-page-aligned (RX+RW shared page) and W|X images.
fn reject_hardened_pe() -> Result<(), &'static str> {
    let before = resources();
    let subpage = minimal_subpage_pe();
    let r_sub = loader::load("nk-align128-test.sys", &subpage);
    let ok_sub = match r_sub {
        Ok(img) => {
            // SAFETY: test image was never entered.
            unsafe { loader::unload(img) };
            true
        }
        Err(_) => false,
    };
    drop(subpage);

    let wx = minimal_native_pe(
        0x1000,
        0x2000,
        SCN_MEM_READ | SCN_MEM_WRITE | SCN_MEM_EXECUTE,
    );
    let r_wx = loader::load("nk-wx-test.sys", &wx);
    let ok_wx = match r_wx {
        Ok(img) => {
            // SAFETY: test image was never entered.
            unsafe { loader::unload(img) };
            true
        }
        Err(_) => false,
    };
    drop(wx);

    let big = minimal_native_pe(
        0x1000,
        (loader::MAX_IMAGE_SIZE as u32) + 0x1000,
        SCN_MEM_READ | SCN_MEM_EXECUTE,
    );
    let r_big = loader::load("nk-big-test.sys", &big);
    let ok_big = matches!(r_big, Err(LoadError::ImageTooLarge));
    drop(r_big);
    drop(big);

    let unaligned = minimal_native_pe(0x1001, 0x2000, SCN_MEM_READ | SCN_MEM_EXECUTE);
    let r_unaligned = loader::load("nk-unaligned-test.sys", &unaligned);
    let ok_unaligned = matches!(r_unaligned, Err(LoadError::Unaligned));
    drop(r_unaligned);
    drop(unaligned);

    if !ok_sub {
        return Err("/ALIGN:128 sub-page-aligned PE image failed to load");
    }
    if !ok_wx {
        return Err("W|X PE image failed to load (should mirror Win10 without HVCI)");
    }
    if !ok_big {
        return Err("oversized PE image was not rejected with ImageTooLarge");
    }
    if !ok_unaligned {
        return Err("non-power-of-two SectionAlignment was not rejected with Unaligned");
    }
    if resources() != before {
        return Err("hardened PE check leaked resources");
    }
    Ok(())
}

static STALE_REINIT_CALLED: AtomicU32 = AtomicU32::new(0);

extern "C" fn stale_reinit_routine(_driver: *mut DRIVER_OBJECT, _context: usize, _count: u32) {
    STALE_REINIT_CALLED.fetch_add(1, Ordering::AcqRel);
}

/// Unloading a driver while a `FILE_OBJECT` is open on its
/// device must keep the PE image mapped (via the pending-delete device's OB
/// reference on `DRIVER_OBJECT`) until `IRP_MJ_CLOSE` finishes, then unmap it
/// cleanly; queued reinitialization routines are drained on unload.
fn unload_with_open_file() -> Result<(), &'static str> {
    let before = resources();
    service::create("SIoctl", "sioctl.sys").map_err(|_| "no service key")?;
    let drv = service::start("SIoctl").map_err(|_| "load failed")?;

    // Queue a reinitialization routine on the driver: unloading must
    // drain it so `reinitialize_drivers` never invokes it after unload.
    STALE_REINIT_CALLED.store(0, Ordering::Release);
    // SAFETY: `drv` is a live loaded `DRIVER_OBJECT`.
    unsafe {
        crate::io::exports::IoRegisterDriverReinitialization(
            drv,
            stale_reinit_routine as *const () as usize,
            0,
        );
    }

    let handle = super::open("\\Device\\SIOCTL").map_err(|_| "could not open \\Device\\SIOCTL")?;
    // Stop the service while `handle` is still open: `DriverUnload` calls
    // `IoDeleteDevice`, leaving the device pending-delete. Its OB reference on
    // `DRIVER_OBJECT` must keep `sioctl.sys` mapped.
    service::stop("SIoctl")?;
    let still_mapped_while_open = loader::module_named("sioctl.sys").is_some();

    // Closing the file delivers `IRP_MJ_CLEANUP` + `IRP_MJ_CLOSE` into the
    // still-mapped `sioctl.sys`, then destroys the device and unmaps the image.
    file::close(handle);
    let unmapped_after_close = loader::module_named("sioctl.sys").is_none();

    // Running reinitialization now must not invoke the drained routine.
    driver::reinitialize_drivers();
    let reinit_calls = STALE_REINIT_CALLED.load(Ordering::Acquire);

    if !still_mapped_while_open {
        return Err("driver image was unmapped while a FILE_OBJECT was still open on its device");
    }
    if !unmapped_after_close {
        return Err("driver image remained mapped after the last FILE_OBJECT closed");
    }
    if reinit_calls != 0 {
        return Err("queued reinitialization routine ran after driver unload");
    }
    if resources() != before {
        return Err("unload with open file leaked resources");
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("ldr.module.kernel", kernel_module);
    r.check("ldr.import.kernel-names", kernel_names);
    if loader::boot_file("sioctl.sys").is_some() && loader::boot_file("cancel.sys").is_some() {
        r.check("io.driver.unload-reentered", unload_reentered);
    } else {
        r.skip(
            "io.driver.unload-reentered",
            format_args!("modules sioctl.sys and cancel.sys not provided"),
        );
    }
    if loader::boot_file("sioctl.sys").is_some() {
        r.check("ldr.module.driver", driver_module);
        r.check("io.driver.unload-open-file", unload_with_open_file);
    } else {
        r.skip(
            "ldr.module.driver",
            format_args!("module sioctl.sys not provided"),
        );
        r.skip(
            "io.driver.unload-open-file",
            format_args!("module sioctl.sys not provided"),
        );
    }
    r.check("ldr.reject.hardened-pe", reject_hardened_pe);
    // A real driver built for the other architecture.
    expect_refusal(
        r,
        "ldr.reject.wrong-machine",
        "wrongarch.sys",
        |e| match e {
            LoadError::Pe(PeError::WrongMachine(m)) => {
                kprintln!("ldr: refused image for machine {m:#06x}");
                true
            }
            _ => false,
        },
    );
    // NK-owned negative PE32+ fixtures (tools/negpe.py): one importing an
    // intentionally unresolvable kernel symbol, and one importing from an
    // intentionally absent library module. Both carry trapping entry points
    // and must be rejected cleanly with zero leaks.
    expect_refusal(
        r,
        "ldr.reject.unresolved-import",
        "unresolved.sys",
        |e| match e {
            LoadError::Unresolved { module, symbol }
                if module.eq_ignore_ascii_case("ntoskrnl.exe")
                    && symbol == "NkIntentionalMissingExport" =>
            {
                kprintln!("ldr: refused image, unresolved import {module}!{symbol}");
                true
            }
            _ => false,
        },
    );
    expect_refusal(
        r,
        "ldr.reject.missing-library",
        "nomodule.sys",
        |e| match e {
            LoadError::NoLibrary { module }
                if module.eq_ignore_ascii_case("nk-nonexistent-lib.sys") =>
            {
                kprintln!("ldr: refused image, no library {module}");
                true
            }
            _ => false,
        },
    );
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
