//! System DLL (`\SystemRoot\System32\ntdll.dll`), `\Device\BootDevice` /
//! `\SystemRoot` symlink resolution, and shared read-only NLS / API-Set v6
//! sections mapped into every user-mode process.

#![allow(dead_code)]

use crate::ex::pushlock::PushLock;
use crate::io::file::{self, OpenRequest};
use crate::mm::{self, PAGE_SIZE};
use crate::ob::{self, object::ObRef};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use nk_bootinfo::{BootInfo, SystemPartition};
use nk_mm::protect::PAGE_READONLY;
use nk_mm::vad::USER_PROBE_VA;
use nk_ntabi::disk::{
    IOCTL_DISK_GET_PARTITION_INFO_EX, PARTITION_INFORMATION_EX, PARTITION_STYLE_GPT,
    PARTITION_STYLE_MBR,
};
use nk_ntabi::ke::KAPC_STATE;
use nk_ntabi::status::*;
use nk_ntabi::user::PS_SYSTEM_DLL_INIT_BLOCK;
use nk_pe::exports::{Export, Exports};
use nk_pe::{DIR_EXPORT, Pe};

/// Resolved export RVAs inside `ntdll.dll`.
#[derive(Clone, Copy)]
pub struct NtdllExports {
    pub preferred_base: u64,
    pub image_size: u64,
    pub ldr_initialize_thunk: u32,
    pub ki_user_apc_dispatcher: u32,
    pub ki_user_exception_dispatcher: u32,
    pub ki_user_callback_dispatcher: u32,
    pub rtl_user_thread_start: u32,
    pub ldr_system_dll_init_block: u32,
}

/// Per-process mapped addresses of `ntdll.dll`, NLS tables, and API-Set v6 map.
#[derive(Clone, Copy)]
pub struct MappedSysDll {
    pub ntdll_base: u64,
    pub ntdll_size: u64,
    pub ldr_initialize_thunk: u64,
    pub ki_user_apc_dispatcher: u64,
    pub ki_user_exception_dispatcher: u64,
    pub ki_user_callback_dispatcher: u64,
    pub rtl_user_thread_start: u64,
    pub ansi_cp_va: u64,
    pub oem_cp_va: u64,
    pub unicode_case_va: u64,
    pub apiset_va: u64,
}

struct CachedSysDll {
    ntdll_section: ObRef<mm::section::Section>,
    exports: NtdllExports,
    nls_section: ObRef<mm::section::Section>,
    oem_cp_off: u64,
    unicode_case_off: u64,
    apiset_section: ObRef<mm::section::Section>,
}

// SAFETY: `ObRef` points to kernel section objects safe to share across threads.
unsafe impl Send for CachedSysDll {}
// SAFETY: as above; `SYSDLL` is guarded by a `PushLock`.
unsafe impl Sync for CachedSysDll {}

static SYSDLL: PushLock<Option<CachedSysDll>> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::SysDll, None);

struct CachedNlsBlob {
    section: ObRef<mm::section::Section>,
    size: usize,
}

// SAFETY: `ObRef` points to a kernel section object safe to share across threads.
unsafe impl Send for CachedNlsBlob {}
// SAFETY: guarded by `PushLock`.
unsafe impl Sync for CachedNlsBlob {}

static LOCALE_NLS: PushLock<Option<CachedNlsBlob>> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::SysDll, None);
static SORT_DEFAULT_NLS: PushLock<Option<CachedNlsBlob>> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::SysDll, None);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn guid_bytes(g: &nk_ntabi::ex::GUID) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&g.Data1.to_le_bytes());
    out[4..6].copy_from_slice(&g.Data2.to_le_bytes());
    out[6..8].copy_from_slice(&g.Data3.to_le_bytes());
    out[8..16].copy_from_slice(&g.Data4);
    out
}

/// Check whether `vol_name` (e.g. `\Device\HarddiskVolume1`) matches `part`.
fn volume_matches(vol_name: &str, part: &SystemPartition) -> bool {
    let req = OpenRequest {
        share_access: 0x3,
        ..OpenRequest::new(vol_name)
    };
    let Ok((handle, _)) = file::open(&req) else {
        return false;
    };
    let mut buf = [0u8; size_of::<PARTITION_INFORMATION_EX>()];
    let res = file::device_control(handle, IOCTL_DISK_GET_PARTITION_INFO_EX, &[], &mut buf);
    file::close(handle);
    let Ok(r) = res else {
        return false;
    };
    if r.status != STATUS_SUCCESS || r.information < size_of::<PARTITION_INFORMATION_EX>() {
        return false;
    }
    // SAFETY: `buf` is at least `size_of::<PARTITION_INFORMATION_EX>()` bytes.
    let info = unsafe {
        buf.as_ptr()
            .cast::<PARTITION_INFORMATION_EX>()
            .read_unaligned()
    };
    match (part.sig_type, info.PartitionStyle) {
        (SystemPartition::SIG_GPT, PARTITION_STYLE_GPT) => {
            // SAFETY: `PartitionStyle == PARTITION_STYLE_GPT` selects the `Gpt` variant.
            let gpt = unsafe { info.Info.Gpt };
            guid_bytes(&gpt.PartitionId) == part.sig
        }
        (SystemPartition::SIG_MBR, PARTITION_STYLE_MBR) => {
            info.StartingOffset == (part.start_lba as i64) * 512
        }
        _ => false,
    }
}

/// Re-export [`crate::io::file::read_file_bytes`] so existing callers keep working
/// while `ldr` and `io` depend only on `io::file` (no upward cycle into `ps`).
pub use crate::io::file::read_file_bytes;

/// `GUID_DEVINTERFACE_VOLUME` (`{53F5630D-B6BF-11D0-94F2-00A0C91EFB8B}`).
const GUID_DEVINTERFACE_VOLUME: [u8; 16] = [
    0x0D, 0x63, 0xF5, 0x53, 0xBF, 0xB6, 0xD0, 0x11, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B,
];

/// Discover candidate mounted/mountable volume device names dynamically from
/// registered PnP `GUID_DEVINTERFACE_VOLUME` interfaces and `\Device` directory
/// entries (`HarddiskVolume*`, `Ramdisk*`), without hardcoding volume indices.
fn discover_volumes() -> Vec<String> {
    let mut volumes: Vec<String> = Vec::new();
    let mut push_unique = |name: String| {
        if !volumes.iter().any(|v| v.eq_ignore_ascii_case(&name)) {
            volumes.push(name);
        }
    };

    // 1. Registered & enabled PnP volume interfaces (`GUID_DEVINTERFACE_VOLUME`).
    for link in crate::pnp::interface::enabled_links(&GUID_DEVINTERFACE_VOLUME) {
        let w = wide(&link);
        if let Ok((obj, rest)) = ob::lookup(None, &w)
            && rest.is_empty()
        {
            // SAFETY: `obj` keeps the resolved volume `DEVICE_OBJECT` alive.
            let canonical = unsafe { ob::query_name(obj.body()) }
                .map(|u| String::from_utf16_lossy(&u))
                .unwrap_or(link);
            push_unique(canonical);
        }
    }

    // 2. Scan `\Device` for `HarddiskVolume*` and `Ramdisk*` device objects
    //    (covers volmgr volumes and WinPE RAMDisk volumes regardless of index).
    if let Ok((dev_dir, rest)) = ob::lookup(None, &wide("\\Device"))
        && rest.is_empty()
        && let Ok(entries) = ob::list_directory(dev_dir.body())
    {
        for entry in entries {
            let name = String::from_utf16_lossy(&entry.name);
            let is_vol = name
                .get(..14)
                .is_some_and(|p| p.eq_ignore_ascii_case("HarddiskVolume"))
                || (name.len() > 7
                    && name
                        .get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case("Ramdisk")));
            if is_vol {
                push_unique(format!("\\Device\\{name}"));
            }
        }
    }
    volumes
}

/// Ensure `\Device\BootDevice` and `\SystemRoot` symbolic links point to the
/// Windows system partition containing `\Windows\System32\ntdll.dll`.
///
/// Discovers volumes dynamically via PnP `GUID_DEVINTERFACE_VOLUME` interfaces
/// and `\Device` enumeration (`HarddiskVolume*`, `Ramdisk*`), preferring the
/// volume matching `BootInfo::system_partition` and falling back to the first
/// volume containing `\Windows\System32\ntdll.dll`.
pub fn ensure_system_root(info: &BootInfo) -> Result<(), NTSTATUS> {
    let sysroot = wide("\\SystemRoot");
    if ob::lookup(None, &sysroot).is_ok() {
        return Ok(());
    }

    // Poll up to 10 seconds for a matching volume to arrive (e.g. while PnP
    // starts `storahci`/`stornvme` -> `disk` -> `partmgr` -> `volmgr`).
    let mut chosen: Option<String> = None;
    let mut fallback: Option<String> = None;
    let mut ticks_since_fallback = 0u32;
    for _ in 0..100 {
        let mut volumes = discover_volumes();
        if info.is_ramdisk() {
            volumes.sort_by_key(|v| {
                !v.get(..15)
                    .is_some_and(|p| p.eq_ignore_ascii_case("\\Device\\Ramdisk"))
            });
        }
        for name in &volumes {
            let is_ramdisk_vol = name
                .get(..15)
                .is_some_and(|p| p.eq_ignore_ascii_case("\\Device\\Ramdisk"));
            if !info.is_ramdisk()
                && info.system_partition.is_present()
                && volume_matches(name, &info.system_partition)
            {
                chosen = Some(name.clone());
                break;
            }
            if fallback.is_none() || (info.is_ramdisk() && is_ramdisk_vol) {
                let probe = format!("{name}\\Windows\\System32\\ntdll.dll");
                let req = OpenRequest {
                    desired_access: 0x8010_0000,
                    share_access: 0x3,
                    ..OpenRequest::new(&probe)
                };
                if let Ok((h, _)) = file::open(&req) {
                    file::close(h);
                    if info.is_ramdisk() && is_ramdisk_vol {
                        chosen = Some(name.clone());
                        break;
                    }
                    if fallback.is_none() {
                        fallback = Some(name.clone());
                    }
                }
            }
        }
        if chosen.is_some() {
            break;
        }
        if fallback.is_some() {
            if (!info.system_partition.is_present() && !info.is_ramdisk())
                || ticks_since_fallback >= 5
            {
                chosen = fallback.take();
                break;
            }
            ticks_since_fallback += 1;
        }
        // SAFETY: delay wait with no dispatcher object.
        unsafe { crate::ke::wait::wait(None, Some(-1_000_000)) };
    }
    let Some(target) = chosen.or(fallback) else {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    };

    let boot_dev = wide("\\Device\\BootDevice");
    let _ = ob::insert_link(&boot_dev, &wide(&target));
    if info.is_winpe() {
        let x_drive = wide("\\GLOBAL??\\X:");
        if ob::lookup(None, &x_drive).is_err() {
            let _ = ob::insert_link(&x_drive, &wide(&target));
        }
    }
    let st = ob::insert_link(&sysroot, &wide("\\Device\\BootDevice\\Windows"));
    if st != STATUS_SUCCESS && st != STATUS_OBJECT_NAME_COLLISION {
        return Err(st);
    }
    kprintln!(
        "ps: \\Device\\BootDevice -> {target}, \\SystemRoot -> \\Device\\BootDevice\\Windows"
    );
    Ok(())
}

/// Lay out a PE32+ file into a temporary virtual image buffer and resolve the
/// required `ntdll.dll` exports.
fn parse_ntdll_exports(bytes: &[u8]) -> Result<NtdllExports, NTSTATUS> {
    let pe = Pe::parse(bytes).map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?;
    let h = pe.headers();
    let img_sz = (h.size_of_image as usize).next_multiple_of(PAGE_SIZE);
    let mut image = vec![0u8; img_sz];
    let hdr_len = (h.size_of_headers as usize).min(bytes.len()).min(img_sz);
    image[..hdr_len].copy_from_slice(&bytes[..hdr_len]);
    for s in pe.sections() {
        let rva = s.rva as usize;
        let raw_off = s.raw_off as usize;
        let copy_len = (s.raw_size as usize).min(s.mem_size() as usize);
        if rva + copy_len <= image.len() && raw_off + copy_len <= bytes.len() {
            image[rva..rva + copy_len].copy_from_slice(&bytes[raw_off..raw_off + copy_len]);
        }
    }
    let Some(exports) =
        Exports::parse(&image, h.dir(DIR_EXPORT)).map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?
    else {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    };
    let resolve = |sym: &[u8]| -> Result<u32, NTSTATUS> {
        match exports
            .by_name(sym)
            .map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?
        {
            Some(Export::Rva(rva)) => Ok(rva),
            _ => Err(STATUS_PROCEDURE_NOT_FOUND),
        }
    };
    Ok(NtdllExports {
        preferred_base: h.image_base,
        image_size: img_sz as u64,
        ldr_initialize_thunk: resolve(b"LdrInitializeThunk")?,
        ki_user_apc_dispatcher: resolve(b"KiUserApcDispatcher")?,
        ki_user_exception_dispatcher: resolve(b"KiUserExceptionDispatcher")?,
        ki_user_callback_dispatcher: resolve(b"KiUserCallbackDispatcher")?,
        rtl_user_thread_start: resolve(b"RtlUserThreadStart")?,
        ldr_system_dll_init_block: resolve(b"LdrSystemDllInitBlock")?,
    })
}

/// Ensure `ntdll.dll`, NLS, and API-Set v6 sections are loaded and cached.
pub fn ensure_loaded() -> Result<(), NTSTATUS> {
    if SYSDLL.read().is_some() {
        return Ok(());
    }
    let ntdll_bytes = read_file_bytes("\\SystemRoot\\System32\\ntdll.dll")?;
    let exports = parse_ntdll_exports(&ntdll_bytes)?;
    let ntdll_name = wide("\\Windows\\System32\\ntdll.dll");
    let ntdll_section = mm::view::create_image_section_from_bytes(&ntdll_name, &ntdll_bytes)?;

    // Build combined page-aligned NLS blob: C_1252, C_437, l_intl.
    let c1252 = nk_nls::c_1252();
    let c437 = nk_nls::c_437();
    let lintl = nk_nls::l_intl();
    let oem_cp_off = c1252.len().next_multiple_of(PAGE_SIZE);
    let unicode_case_off = (oem_cp_off + c437.len()).next_multiple_of(PAGE_SIZE);
    let total_nls = (unicode_case_off + lintl.len()).next_multiple_of(PAGE_SIZE);
    let mut nls_blob = vec![0u8; total_nls];
    nls_blob[..c1252.len()].copy_from_slice(&c1252);
    nls_blob[oem_cp_off..oem_cp_off + c437.len()].copy_from_slice(&c437);
    nls_blob[unicode_case_off..unicode_case_off + lintl.len()].copy_from_slice(&lintl);
    let nls_section = mm::view::create_pagefile_section_from_bytes(&nls_blob, PAGE_READONLY)?;

    let mut host_cache: BTreeMap<String, bool> = BTreeMap::new();
    let apiset_blob = nk_apiset::build_filtered_map(|target| {
        if target.len() >= 4 && target[target.len() - 4..].eq_ignore_ascii_case(".sys") {
            return true;
        }
        let key = target.to_ascii_lowercase();
        if let Some(&present) = host_cache.get(&key) {
            return present;
        }
        let probe = format!("\\SystemRoot\\System32\\{target}");
        let req = OpenRequest {
            share_access: 0x3,
            ..OpenRequest::new(&probe)
        };
        let present = match file::open(&req) {
            Ok((h, _)) => {
                file::close(h);
                true
            }
            Err(_) => false,
        };
        host_cache.insert(key, present);
        present
    });
    let apiset_section = mm::view::create_pagefile_section_from_bytes(&apiset_blob, PAGE_READONLY)?;

    let mut guard = SYSDLL.lock();
    if guard.is_none() {
        *guard = Some(CachedSysDll {
            ntdll_section,
            exports,
            nls_section,
            oem_cp_off: oem_cp_off as u64,
            unicode_case_off: unicode_case_off as u64,
            apiset_section,
        });
    }
    Ok(())
}

/// Map `ntdll.dll`, the read-only NLS tables, and the API-Set v6 schema into
/// `process`, and patch `ntdll!LdrSystemDllInitBlock` in `process`'s address space.
///
/// # Safety
/// `process` is a live non-System `EPROCESS` with an initialized `AddressSpace`.
pub unsafe fn map_into_process(
    process: *mut super::process::Process,
) -> Result<MappedSysDll, NTSTATUS> {
    ensure_loaded()?;
    // SAFETY: per the contract.
    let space =
        unsafe { super::process::address_space(process) }.ok_or(STATUS_INVALID_PARAMETER)?;

    let (ntdll_base, ntdll_size, exports, nls_base, oem_off, case_off, apiset_base) = {
        let guard = SYSDLL.read();
        let cached = guard.as_ref().ok_or(STATUS_UNSUCCESSFUL)?;
        // SAFETY: `cached.*_section` are live `SECTION_TYPE` objects held by `guard`.
        let (ntdll_base, ntdll_size, _) = unsafe {
            mm::view::map_view_in_space(
                cached.ntdll_section.as_ptr(),
                space,
                0,
                0,
                0,
                0,
                nk_mm::protect::PAGE_EXECUTE_WRITECOPY,
                USER_PROBE_VA,
            )
        }?;
        // SAFETY: as above.
        let (nls_base, _, _) = unsafe {
            mm::view::map_view_in_space(
                cached.nls_section.as_ptr(),
                space,
                0,
                0,
                0,
                0,
                PAGE_READONLY,
                USER_PROBE_VA,
            )
        }?;
        // SAFETY: as above.
        let (apiset_base, _, _) = unsafe {
            mm::view::map_view_in_space(
                cached.apiset_section.as_ptr(),
                space,
                0,
                0,
                0,
                0,
                PAGE_READONLY,
                USER_PROBE_VA,
            )
        }?;
        (
            ntdll_base,
            ntdll_size,
            cached.exports,
            nls_base,
            cached.oem_cp_off,
            cached.unicode_case_off,
            apiset_base,
        )
    };

    // Patch `ntdll!LdrSystemDllInitBlock` in the target process (triggers CoW on `.mrdata`).
    let rng = crate::ex::entropy::random_u32() | 1;
    let init_block = PS_SYSTEM_DLL_INIT_BLOCK {
        Size: size_of::<PS_SYSTEM_DLL_INIT_BLOCK>() as u32,
        _pad0: 0,
        SystemDllWowRelocation: 0,
        SystemDllNativeRelocation: ntdll_base.wrapping_sub(exports.preferred_base),
        Wow64SharedInformation: [0; 16],
        RngData: rng,
        Flags: 0,
        MitigationOptionsMap: [0; 3],
        CfgBitMap: 0,
        CfgBitMapSize: 0,
        Wow64CfgBitMap: 0,
        Wow64CfgBitMapSize: 0,
        MitigationAuditOptionsMap: [0; 3],
    };
    let init_block_va = ntdll_base + u64::from(exports.ldr_system_dll_init_block);
    let mut apc_state = core::mem::MaybeUninit::<KAPC_STATE>::zeroed();
    // SAFETY: `process` is a live `EPROCESS`; `init_block_va` lies inside `ntdll.dll`'s `.mrdata`
    // (mapped WRITECOPY), and `mm::user::copy` fault-protects the write.
    let patch_res = unsafe {
        super::process::KeStackAttachProcess(process, apc_state.as_mut_ptr());
        let r = mm::user::copy(
            core::ptr::with_exposed_provenance_mut(init_block_va as usize),
            (&raw const init_block).cast::<u8>(),
            size_of::<PS_SYSTEM_DLL_INIT_BLOCK>(),
        );
        super::process::KeUnstackDetachProcess(apc_state.as_mut_ptr());
        r
    };
    if patch_res.is_err() {
        return Err(STATUS_ACCESS_VIOLATION);
    }

    Ok(MappedSysDll {
        ntdll_base,
        ntdll_size,
        ldr_initialize_thunk: ntdll_base + u64::from(exports.ldr_initialize_thunk),
        ki_user_apc_dispatcher: ntdll_base + u64::from(exports.ki_user_apc_dispatcher),
        ki_user_exception_dispatcher: ntdll_base + u64::from(exports.ki_user_exception_dispatcher),
        ki_user_callback_dispatcher: ntdll_base + u64::from(exports.ki_user_callback_dispatcher),
        rtl_user_thread_start: ntdll_base + u64::from(exports.rtl_user_thread_start),
        ansi_cp_va: nls_base,
        oem_cp_va: nls_base + oem_off,
        unicode_case_va: nls_base + case_off,
        apiset_va: apiset_base,
    })
}

/// Load a read-only NLS file section into `cache` (if not already loaded) and
/// map a read-only view into `process`.
///
/// # Safety
/// `process` must be a live user `EPROCESS` with an initialized `AddressSpace`.
unsafe fn map_cached_nls_file(
    process: *mut super::process::Process,
    cache: &PushLock<Option<CachedNlsBlob>>,
    paths: &[&str],
) -> Result<(u64, usize), NTSTATUS> {
    // SAFETY: per the contract.
    let space =
        unsafe { super::process::address_space(process) }.ok_or(STATUS_INVALID_PARAMETER)?;
    if cache.read().is_none() {
        let mut loaded: Option<Vec<u8>> = None;
        for path in paths {
            if let Ok(bytes) = read_file_bytes(path)
                && !bytes.is_empty()
            {
                loaded = Some(bytes);
                break;
            }
        }
        let Some(bytes) = loaded else {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        };
        let size = bytes.len();
        let section = mm::view::create_pagefile_section_from_bytes(&bytes, PAGE_READONLY)?;
        let mut guard = cache.lock();
        if guard.is_none() {
            *guard = Some(CachedNlsBlob { section, size });
        }
    }
    let guard = cache.read();
    let cached = guard.as_ref().ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    // SAFETY: `cached.section` is a live `SECTION_TYPE` object held by `guard`.
    let (base, _, _) = unsafe {
        mm::view::map_view_in_space(
            cached.section.as_ptr(),
            space,
            0,
            0,
            0,
            0,
            PAGE_READONLY,
            USER_PROBE_VA,
        )
    }?;
    Ok((base, cached.size))
}

/// Map `\SystemRoot\System32\locale.nls` read-only into `process`.
///
/// # Safety
/// `process` must be a live user `EPROCESS`.
pub unsafe fn map_locale_nls_into(
    process: *mut super::process::Process,
) -> Result<(u64, usize), NTSTATUS> {
    // SAFETY: per the contract.
    unsafe {
        map_cached_nls_file(
            process,
            &LOCALE_NLS,
            &["\\SystemRoot\\System32\\locale.nls"],
        )
    }
}

/// Map a requested NLS section (`nls_type`, `code_page`) read-only into `process`.
///
/// # Safety
/// `process` must be a live user `EPROCESS`.
pub unsafe fn map_nls_section_into(
    process: *mut super::process::Process,
    nls_type: u32,
    code_page: u32,
) -> Result<(u64, u32), NTSTATUS> {
    // SAFETY: per the contract.
    let space =
        unsafe { super::process::address_space(process) }.ok_or(STATUS_INVALID_PARAMETER)?;
    match nls_type {
        // Code page section (`C_<cp>.NLS`).
        11 => {
            // Fast-path built-in 1252 / 437 tables already mapped in every user process.
            // SAFETY: per the contract.
            if let Some(state) = unsafe { super::process::user_state(process) } {
                if code_page == 1252 && state.sysdll.ansi_cp_va != 0 {
                    return Ok((state.sysdll.ansi_cp_va, nk_nls::c_1252().len() as u32));
                }
                if code_page == 437 && state.sysdll.oem_cp_va != 0 {
                    return Ok((state.sysdll.oem_cp_va, nk_nls::c_437().len() as u32));
                }
            }
            let path = format!("\\SystemRoot\\System32\\C_{code_page}.NLS");
            let bytes = read_file_bytes(&path).map_err(|_| STATUS_OBJECT_NAME_NOT_FOUND)?;
            if bytes.is_empty() {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            }
            let len = bytes.len() as u32;
            let section = mm::view::create_pagefile_section_from_bytes(&bytes, PAGE_READONLY)?;
            // SAFETY: `section` is live.
            let (base, _, _) = unsafe {
                mm::view::map_view_in_space(
                    section.as_ptr(),
                    space,
                    0,
                    0,
                    0,
                    0,
                    PAGE_READONLY,
                    USER_PROBE_VA,
                )
            }?;
            Ok((base, len))
        }
        // SortDefault table (NLS sort keys / default sort table).
        14 | 15 => {
            // SAFETY: per the contract.
            let (base, size) = unsafe {
                map_cached_nls_file(
                    process,
                    &SORT_DEFAULT_NLS,
                    &[
                        "\\SystemRoot\\Globalization\\Sorting\\SortDefault.nls",
                        "\\SystemRoot\\System32\\SortDefault.nls",
                    ],
                )
            }?;
            Ok((base, size as u32))
        }
        _ => Err(STATUS_OBJECT_NAME_NOT_FOUND),
    }
}
