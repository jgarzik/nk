//! System DLL (`\SystemRoot\System32\ntdll.dll`), `\Device\BootDevice` /
//! `\SystemRoot` symlink resolution, and shared read-only NLS / API-Set v6
//! sections mapped into every user-mode process.

#![allow(dead_code)]

use crate::executive::pushlock::PushLock;
use crate::io::file::{self, KernelFile, OpenRequest};
use crate::memory::{self, PAGE_SIZE};
use crate::object::{self, object::ObRef};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use nk_bootinfo::{BootInfo, SystemPartition};
use nk_memory::protect::PAGE_READONLY;
use nk_memory::vad::USER_PROBE_VA;
use nk_ntabi::disk::{
    IOCTL_DISK_GET_PARTITION_INFO_EX, PARTITION_INFORMATION_EX, PARTITION_STYLE_GPT,
    PARTITION_STYLE_MBR,
};
use nk_ntabi::status::*;
use nk_ntabi::user::PS_SYSTEM_DLL_INIT_BLOCK;
use nk_pe::exports::{Export, Exports};
use nk_pe::{DIR_EXPORT, Pe};

/// Resolved export RVAs inside `ntdll.dll`.
#[derive(Clone, Copy)]
pub(crate) struct NtdllExports {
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
pub(crate) struct MappedSysDll {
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
    ntdll_section: ObRef<memory::section::Section>,
    exports: NtdllExports,
    nls_section: ObRef<memory::section::Section>,
    oem_cp_off: u64,
    unicode_case_off: u64,
    apiset_section: ObRef<memory::section::Section>,
}

static SYSDLL: PushLock<Option<CachedSysDll>> =
    PushLock::ranked(crate::executive::pushlock::PassiveRank::SysDll, None);

struct CachedNlsBlob {
    section: ObRef<memory::section::Section>,
    size: usize,
}

static LOCALE_NLS: PushLock<Option<CachedNlsBlob>> =
    PushLock::ranked(crate::executive::pushlock::PassiveRank::SysDll, None);
static SORT_DEFAULT_NLS: PushLock<Option<CachedNlsBlob>> =
    PushLock::ranked(crate::executive::pushlock::PassiveRank::SysDll, None);
static BOOT_SYSTEM_PARTITION: nk_kcore::BootOnce<SystemPartition> = nk_kcore::BootOnce::new();
static SYSTEM_PARTITION_DEVICE: nk_kcore::BootOnce<String> = nk_kcore::BootOnce::new();

/// Resolved device path of the EFI System Partition ("system partition" in
/// Windows NT terms, e.g. `\Device\HarddiskVolume1`) for
/// `NtQuerySystemInformation(SystemSystemPartitionInformation /* 98 */)`.
pub(crate) fn system_partition_device() -> Option<&'static str> {
    if let Some(cached) = SYSTEM_PARTITION_DEVICE.try_get() {
        return Some(cached.as_str());
    }
    let esp = BOOT_SYSTEM_PARTITION.try_get()?;
    if !esp.is_present() {
        return None;
    }
    for name in discover_volumes() {
        if volume_matches(&name, esp) {
            SYSTEM_PARTITION_DEVICE.try_init(name).ok();
            return SYSTEM_PARTITION_DEVICE.try_get().map(String::as_str);
        }
    }
    None
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Open a kernel-owned system file during boot / sysdll initialization.
fn open_system_file(req: &OpenRequest<'_>) -> Result<KernelFile, NtError> {
    KernelFile::open_kernel(req).map(|(kf, _)| kf)
}

/// Read an entire fixed system file (`ntdll.dll`, NLS tables) under `KernelMode`.
fn read_system_file(path: &str) -> Result<Vec<u8>, NtError> {
    file::read_kernel_file_bytes(path)
}

/// Check whether `vol_name` (e.g. `\Device\HarddiskVolume1`) matches `part`.
fn volume_matches(vol_name: &str, part: &SystemPartition) -> bool {
    let req = OpenRequest {
        share_access: 0x3,
        ..OpenRequest::new(vol_name)
    };
    let Ok(kf) = open_system_file(&req) else {
        return false;
    };
    let mut buf = [0u8; size_of::<PARTITION_INFORMATION_EX>()];
    let res = kf.device_control(IOCTL_DISK_GET_PARTITION_INFO_EX, &[], &mut buf);
    drop(kf);
    let Ok(r) = res else {
        return false;
    };
    if r.status != STATUS_SUCCESS || r.information < size_of::<PARTITION_INFORMATION_EX>() {
        return false;
    }
    const OFF_STYLE: usize = core::mem::offset_of!(PARTITION_INFORMATION_EX, PartitionStyle);
    const OFF_START: usize = core::mem::offset_of!(PARTITION_INFORMATION_EX, StartingOffset);
    const OFF_GPT_ID: usize = core::mem::offset_of!(PARTITION_INFORMATION_EX, Info)
        + core::mem::offset_of!(nk_ntabi::disk::PARTITION_INFORMATION_GPT, PartitionId);
    let style = u32::from_le_bytes(buf[OFF_STYLE..OFF_STYLE + 4].try_into().unwrap_or([0; 4]));
    match (part.sig_type, style) {
        (SystemPartition::SIG_GPT, PARTITION_STYLE_GPT) => {
            buf[OFF_GPT_ID..OFF_GPT_ID + 16] == part.sig
        }
        (SystemPartition::SIG_MBR, PARTITION_STYLE_MBR) => {
            let start =
                i64::from_le_bytes(buf[OFF_START..OFF_START + 8].try_into().unwrap_or([0; 8]));
            start == (part.start_lba as i64) * 512
        }
        _ => false,
    }
}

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
        if let Ok((obj, rest)) = object::lookup(None, &w)
            && rest.is_empty()
        {
            let canonical = obj
                .query_name()
                .map(|u| String::from_utf16_lossy(&u))
                .unwrap_or(link);
            push_unique(canonical);
        }
    }

    // 2. Scan `\Device` for `HarddiskVolume*` and `Ramdisk*` device objects
    //    (covers volmgr volumes and WinPE RAMDisk volumes regardless of index).
    if let Ok((dev_dir, rest)) = object::lookup(None, &wide("\\Device"))
        && rest.is_empty()
        && let Ok(dev_dir) = dev_dir.downcast::<object::object::DirectoryBody>()
        && let Ok(entries) = dev_dir.list_entries()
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
/// Windows OS volume ("boot partition") containing `\Windows\System32\ntdll.dll`,
/// and resolve the EFI System Partition ("system partition") for
/// `SystemSystemPartitionInformation` (class 98).
///
/// Discovers volumes dynamically via PnP `GUID_DEVINTERFACE_VOLUME` interfaces
/// and `\Device` enumeration (`HarddiskVolume*`, `Ramdisk*`), preferring the
/// volume matching `BootInfo::windows_partition` and falling back to the first
/// volume containing `\Windows\System32\ntdll.dll`.
pub(crate) fn ensure_system_root(info: &BootInfo) -> Result<(), NtError> {
    BOOT_SYSTEM_PARTITION.try_init(info.system_partition).ok();
    let sysroot = wide("\\SystemRoot");
    if object::lookup(None, &sysroot).is_ok() {
        return Ok(());
    }

    // Poll up to 10 seconds for a matching volume to arrive (e.g. while PnP
    // starts `storahci`/`stornvme` -> `disk` -> `partmgr` -> `volmgr`).
    let mut chosen: Option<String> = None;
    let mut fallback: Option<String> = None;
    let mut esp_device: Option<String> = None;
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
            if esp_device.is_none()
                && info.system_partition.is_present()
                && volume_matches(name, &info.system_partition)
            {
                esp_device = Some(name.clone());
            }
            if !info.is_ramdisk()
                && info.windows_partition.is_present()
                && volume_matches(name, &info.windows_partition)
            {
                chosen = Some(name.clone());
                if esp_device.is_some() || !info.system_partition.is_present() {
                    break;
                }
            }
            if chosen.is_none() && (fallback.is_none() || (info.is_ramdisk() && is_ramdisk_vol)) {
                let probe = format!("{name}\\Windows\\System32\\ntdll.dll");
                let req = OpenRequest {
                    desired_access: 0x8010_0000,
                    share_access: 0x3,
                    ..OpenRequest::new(&probe)
                };
                if open_system_file(&req).is_ok() {
                    if info.is_ramdisk() && is_ramdisk_vol {
                        chosen = Some(name.clone());
                        if esp_device.is_some() || !info.system_partition.is_present() {
                            break;
                        }
                    } else if fallback.is_none() {
                        fallback = Some(name.clone());
                    }
                }
            }
        }
        if chosen.is_some() {
            break;
        }
        if fallback.is_some() {
            if (!info.windows_partition.is_present() && !info.is_ramdisk())
                || ticks_since_fallback >= 5
            {
                chosen = fallback.take();
                break;
            }
            ticks_since_fallback += 1;
        }
        // SAFETY: delay wait with no dispatcher object.
        unsafe { crate::kcore::wait::wait(None, Some(-1_000_000)) };
    }
    let Some(target) = chosen.or(fallback) else {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND));
    };

    let boot_dev = wide("\\Device\\BootDevice");
    let _ = object::insert_link(&boot_dev, &wide(&target));
    if let Some(esp) = esp_device {
        SYSTEM_PARTITION_DEVICE.try_init(esp).ok();
    } else if !info.system_partition.is_present() {
        // Non-partitioned / single-volume boot without a UEFI HD device path.
        SYSTEM_PARTITION_DEVICE.try_init(target.clone()).ok();
    }
    if info.is_winpe() {
        let x_drive = wide("\\GLOBAL??\\X:");
        if object::lookup(None, &x_drive).is_err() {
            let _ = object::insert_link(&x_drive, &wide(&target));
        }
    }
    let st = object::insert_link(&sysroot, &wide("\\Device\\BootDevice\\Windows"));
    if st != STATUS_OBJECT_NAME_COLLISION {
        NtSuccess::from_status(st)?;
    }
    let esp_label = SYSTEM_PARTITION_DEVICE
        .try_get()
        .map_or("<pending>", String::as_str);
    kprintln!(
        "ps: \\Device\\BootDevice -> {target}, \\SystemRoot -> \\Device\\BootDevice\\Windows (ESP -> {esp_label})"
    );
    Ok(())
}

/// Lay out a PE32+ file into a temporary virtual image buffer and resolve the
/// required `ntdll.dll` exports.
fn parse_ntdll_exports(bytes: &[u8]) -> Result<NtdllExports, NtError> {
    let pe = Pe::parse(bytes).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_IMAGE_FORMAT))?;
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
    let Some(exports) = Exports::parse(&image, h.dir(DIR_EXPORT))
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_IMAGE_FORMAT))?
    else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_IMAGE_FORMAT));
    };
    let resolve = |sym: &[u8]| -> Result<u32, NtError> {
        match exports
            .by_name(sym)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_IMAGE_FORMAT))?
        {
            Some(Export::Rva(rva)) => Ok(rva),
            _ => Err(nk_ntabi::nt_err!(STATUS_PROCEDURE_NOT_FOUND)),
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
pub(crate) fn ensure_loaded() -> Result<(), NtError> {
    if SYSDLL.read().is_some() {
        return Ok(());
    }
    let ntdll_bytes = read_system_file("\\SystemRoot\\System32\\ntdll.dll")?;
    let exports = parse_ntdll_exports(&ntdll_bytes)?;
    let ntdll_name = wide("\\Windows\\System32\\ntdll.dll");
    let ntdll_section = memory::view::create_image_section_from_bytes(&ntdll_name, &ntdll_bytes)?;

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
    let nls_section = memory::view::create_pagefile_section_from_bytes(&nls_blob, PAGE_READONLY)?;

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
        let present = open_system_file(&req).is_ok();
        host_cache.insert(key, present);
        present
    });
    let apiset_section =
        memory::view::create_pagefile_section_from_bytes(&apiset_blob, PAGE_READONLY)?;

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
pub(crate) fn map_into_process(process: &super::process::Process) -> Result<MappedSysDll, NtError> {
    ensure_loaded()?;
    let space = process
        .space()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;

    let (ntdll_base, ntdll_size, exports, nls_base, oem_off, case_off, apiset_base) = {
        let guard = SYSDLL.read();
        let cached = guard
            .as_ref()
            .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
        // SAFETY: `cached.*_section` are live `SECTION_TYPE` objects held by `guard`.
        let (ntdll_base, ntdll_size, _) = unsafe {
            memory::view::map_view_in_space(
                cached.ntdll_section.as_ptr(),
                space,
                0,
                0,
                0,
                0,
                nk_memory::protect::PAGE_EXECUTE_WRITECOPY,
                USER_PROBE_VA,
            )
        }?;
        // SAFETY: as above.
        let (nls_base, _, _) = unsafe {
            memory::view::map_view_in_space(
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
            memory::view::map_view_in_space(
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
    let rng = crate::executive::entropy::random_u32() | 1;
    const { assert!(size_of::<PS_SYSTEM_DLL_INIT_BLOCK>() <= u32::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "PS_SYSTEM_DLL_INIT_BLOCK size is compile-time asserted to fit in u32"
    )]
    let init_block_size = size_of::<PS_SYSTEM_DLL_INIT_BLOCK>() as u32;
    let init_block = PS_SYSTEM_DLL_INIT_BLOCK {
        Size: init_block_size,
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
    let patch_res = super::process::with_attached_process(process, |att| {
        crate::syscall::capture::UserHalf::attached(att)
            .user_out::<PS_SYSTEM_DLL_INIT_BLOCK>(crate::rt::usize_from_u64(init_block_va))
            .write(init_block)
            .map_err(|_| ())
    });
    if patch_res.is_err() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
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

/// Hook invoked on freshly read NLS bytes before the section is cached.
type NlsLoadHook = fn(&[u8]) -> Result<(), NtError>;

/// Load a read-only NLS file section into `cache` (if not already loaded) and
/// map a read-only view into `process`. If `on_load` is provided, it runs on
/// the freshly read bytes before the section is cached so a transient OOM
/// retries on the next open rather than pinning the cache without side effects.
fn map_cached_nls_file(
    process: &super::process::Process,
    cache: &PushLock<Option<CachedNlsBlob>>,
    paths: &[&str],
    on_load: Option<NlsLoadHook>,
) -> Result<(u64, usize), NtError> {
    let space = process
        .space()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    if cache.read().is_none() {
        let mut loaded: Option<Vec<u8>> = None;
        for path in paths {
            if let Ok(bytes) = read_system_file(path)
                && !bytes.is_empty()
            {
                loaded = Some(bytes);
                break;
            }
        }
        let Some(bytes) = loaded else {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND));
        };
        if let Some(hook) = on_load {
            hook(&bytes)?;
        }
        let size = bytes.len();
        let section = memory::view::create_pagefile_section_from_bytes(&bytes, PAGE_READONLY)?;
        let mut guard = cache.lock();
        if guard.is_none() {
            *guard = Some(CachedNlsBlob { section, size });
        }
    }
    let guard = cache.read();
    let cached = guard
        .as_ref()
        .ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
    // SAFETY: `cached.section` is a live `SECTION_TYPE` object held by `guard`.
    let (base, _, _) = unsafe {
        memory::view::map_view_in_space(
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
pub(crate) fn map_locale_nls_into(
    process: &super::process::Process,
) -> Result<(u64, usize), NtError> {
    map_cached_nls_file(
        process,
        &LOCALE_NLS,
        &["\\SystemRoot\\System32\\locale.nls"],
        Some(crate::executive::locale::register_nls),
    )
}

/// Map a requested NLS section (`nls_type`, `code_page`) read-only into `process`.
pub(crate) fn map_nls_section_into(
    process: &super::process::Process,
    nls_type: u32,
    code_page: u32,
) -> Result<(u64, u32), NtError> {
    let space = process
        .space()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    match nls_type {
        // Code page section (`C_<cp>.NLS`).
        11 => {
            // Fast-path built-in 1252 / 437 tables already mapped in every user process.
            if let Some(state) = process.user_state() {
                if code_page == 1252 && state.sysdll.ansi_cp_va != 0 {
                    let len = u32::try_from(nk_nls::c_1252().len())
                        .expect("built-in c_1252 NLS table fits in u32");
                    return Ok((state.sysdll.ansi_cp_va, len));
                }
                if code_page == 437 && state.sysdll.oem_cp_va != 0 {
                    let len = u32::try_from(nk_nls::c_437().len())
                        .expect("built-in c_437 NLS table fits in u32");
                    return Ok((state.sysdll.oem_cp_va, len));
                }
            }
            let path = format!("\\SystemRoot\\System32\\C_{code_page}.NLS");
            let bytes = read_system_file(&path)
                .map_err(|_| nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
            if bytes.is_empty() {
                return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND));
            }
            let len = u32::try_from(bytes.len())
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
            let section = memory::view::create_pagefile_section_from_bytes(&bytes, PAGE_READONLY)?;
            // SAFETY: `section` is live.
            let (base, _, _) = unsafe {
                memory::view::map_view_in_space(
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
            let (base, size) = map_cached_nls_file(
                process,
                &SORT_DEFAULT_NLS,
                &[
                    "\\SystemRoot\\Globalization\\Sorting\\SortDefault.nls",
                    "\\SystemRoot\\System32\\SortDefault.nls",
                ],
                None,
            )?;
            let size_u32 = u32::try_from(size)
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
            Ok((base, size_u32))
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)),
    }
}
