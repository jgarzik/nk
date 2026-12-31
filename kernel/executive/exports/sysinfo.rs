//! WDK driver DDI exports extracted from `kernel/executive/sysinfo.rs`.

#![allow(non_snake_case)]

use super::super::sysinfo::*;
use crate::kcore::irql;
use crate::lib::executive::sysinfo::{self as rules, AuxAnswer};
use crate::rtl;
use core::ffi::c_void;
use nk_ntabi::io::{DRIVER_OBJECT, UNICODE_STRING};
use nk_ntabi::status::*;
use nk_ntabi::sysinfo::*;

/// `RtlQueryModuleInformation`, which the WDK's auxiliary library
/// (`AuxKlibQueryModuleInformation`) calls: the loaded modules, each as
/// its base alone (`size_per_module` 8) or as `AUX_MODULE_EXTENDED_INFO`
/// (0x110). With no buffer, the length needed. Without memory to list
/// them, `STATUS_INSUFFICIENT_RESOURCES`, and nothing is written.
///
/// # Safety
/// `information_length` is readable and writable; `buffer` is null or
/// writable for the length stated there.
pub(crate) unsafe extern "C" fn RtlQueryModuleInformation(
    information_length: *mut u32,
    size_per_module: u32,
    buffer: *mut c_void,
) -> NTSTATUS {
    let Some(list) = listed() else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // The length is read only once a buffer makes it matter, as on
    // Windows.
    let given = if buffer.is_null() {
        0
    } else {
        // SAFETY: per the contract.
        unsafe { information_length.read_unaligned() }
    };
    let answer = rules::aux_modules(
        u32::try_from(list.len()).unwrap_or(u32::MAX),
        size_per_module,
        buffer.addr(),
        given,
    );
    let (status, length) = match answer {
        AuxAnswer::BadSize => return STATUS_INVALID_PARAMETER_2,
        AuxAnswer::Misaligned => return STATUS_INVALID_PARAMETER_3,
        AuxAnswer::Needed(length) => (STATUS_SUCCESS, length),
        AuxAnswer::TooSmall(length) => (STATUS_BUFFER_TOO_SMALL, length),
        AuxAnswer::Written(length) => {
            for (index, module) in list.iter().enumerate() {
                let entry = buffer
                    .cast::<u8>()
                    .wrapping_add(index * size_per_module as usize);
                let base_slot = entry
                    .wrapping_add(core::mem::offset_of!(AUX_MODULE_EXTENDED_INFO, ImageBase))
                    .cast::<*mut c_void>();
                // SAFETY: caller buffer is aligned and holds `list.len()` entries of `size_per_module`.
                unsafe { base_slot.write(module.base as *mut c_void) };
                if size_per_module == rules::AUX_EXTENDED {
                    let size_slot = entry
                        .wrapping_add(core::mem::offset_of!(AUX_MODULE_EXTENDED_INFO, ImageSize))
                        .cast::<u32>();
                    // SAFETY: `size_per_module == AUX_EXTENDED`, so `ImageSize` lies within the entry.
                    unsafe { size_slot.write(module.size) };
                    let offset_slot = entry
                        .wrapping_add(core::mem::offset_of!(
                            AUX_MODULE_EXTENDED_INFO,
                            FileNameOffset
                        ))
                        .cast::<u16>();
                    // SAFETY: `size_per_module == AUX_EXTENDED`, so `FileNameOffset` lies within the entry.
                    unsafe { offset_slot.write(module.file_name) };
                    let path_slot = entry
                        .wrapping_add(core::mem::offset_of!(
                            AUX_MODULE_EXTENDED_INFO,
                            FullPathName
                        ))
                        .cast::<[u8; nk_ntabi::sysinfo::MODULE_PATH_LENGTH]>();
                    // SAFETY: `size_per_module == AUX_EXTENDED`, so `FullPathName` lies within the entry.
                    unsafe { path_slot.write(module.path) };
                }
            }
            (STATUS_SUCCESS, length)
        }
    };
    // SAFETY: per the contract.
    unsafe { information_length.write_unaligned(length) };
    status
}

/// [`PsGetVersion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-psgetversion):
/// the version `RtlGetVersion` reports, each part only if asked for,
/// and an empty service-pack string. `FALSE`: not a checked build.
///
/// # Safety
/// Each pointer is null or writable.
pub(crate) unsafe extern "C" fn PsGetVersion(
    major: *mut u32,
    minor: *mut u32,
    build: *mut u32,
    csd_version: *mut UNICODE_STRING,
) -> u8 {
    let (major_version, minor_version, build_number) = rtl::VERSION;
    if !major.is_null() {
        // SAFETY: caller guarantees non-null `major` is writable.
        unsafe { major.write_unaligned(major_version) };
    }
    if !minor.is_null() {
        // SAFETY: caller guarantees non-null `minor` is writable.
        unsafe { minor.write_unaligned(minor_version) };
    }
    if !build.is_null() {
        // SAFETY: caller guarantees non-null `build` is writable.
        unsafe { build.write_unaligned(build_number & 0xFFFF) };
    }
    if !csd_version.is_null() {
        // SAFETY: caller guarantees non-null `csd_version` is writable.
        unsafe {
            csd_version.write_unaligned(UNICODE_STRING {
                Length: 0,
                MaximumLength: 0,
                Buffer: core::ptr::null_mut(),
            });
        }
    }
    0
}

/// [`MmIsDriverVerifying`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisdriververifying):
/// zero. NK has no driver verifier, so no driver is being verified.
pub(crate) extern "C" fn MmIsDriverVerifying(_driver: *mut DRIVER_OBJECT) -> u32 {
    0
}

/// [`MmIsDriverVerifyingByAddress`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisdriververifyingbyaddress):
/// NK has no Driver Verifier, so no address is being verified.
pub(crate) extern "C" fn MmIsDriverVerifyingByAddress(_address: *mut c_void) -> u32 {
    0
}

/// `MmIsDriverSuspectForVerifier`: NK has no Driver Verifier.
pub(crate) extern "C" fn MmIsDriverSuspectForVerifier(_driver: *mut DRIVER_OBJECT) -> u32 {
    0
}

/// [`MmIsThisAnNtAsSystem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisthisanntassystem):
/// `FALSE` (NK reports `VER_NT_WORKSTATION`, matching `KUSER_SHARED_DATA.NtProductType = 1`).
pub(crate) extern "C" fn MmIsThisAnNtAsSystem() -> u8 {
    0
}

/// [`MmIsVerifierEnabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisverifierenabled):
/// `STATUS_NOT_SUPPORTED`, with no flags: NK has no driver verifier.
/// That is Windows' answer with its verifier off.
///
/// # Safety
/// `verifier_flags` is null or writable.
pub(crate) unsafe extern "C" fn MmIsVerifierEnabled(verifier_flags: *mut u32) -> NTSTATUS {
    if !verifier_flags.is_null() {
        // SAFETY: per the contract.
        unsafe { verifier_flags.write_unaligned(0) };
    }
    STATUS_NOT_SUPPORTED
}

/// [`MmAddVerifierThunks`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmaddverifierthunks):
/// `STATUS_NOT_SUPPORTED`, Windows' answer with its verifier off: the
/// thunks are not looked at.
pub(crate) extern "C" fn MmAddVerifierThunks(_thunk_buffer: *mut c_void, _size: u32) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

/// `ExIsSoftBoot` (exported, not documented): whether the system was
/// started by a soft restart, with the firmware skipped. NK is always
/// started by firmware.
pub(crate) extern "C" fn ExIsSoftBoot() -> u8 {
    0
}

/// [`MmIsAddressValid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisaddressvalid):
/// whether reading the address would not fault: whether it is mapped,
/// as the processor reads its page tables. Callable at any IRQL.
pub(crate) extern "C" fn MmIsAddressValid(virtual_address: *const c_void) -> u8 {
    let address = virtual_address.addr() as u64;
    // An address is 48 bits, sign-extended, on both architectures: one
    // that is not names nothing, whatever a walk of the tables with its
    // low bits would find.
    let canonical = ((address as i64) << 16) >> 16 == address as i64;
    u8::from(canonical && crate::memory::map::physical(address).is_some())
}

/// `DbgkWerCaptureLiveKernelDump`: write a dump of the running system
/// for error reporting. NK cannot: it answers as Windows does before
/// its live-dump support has started, `STATUS_DEVICE_NOT_READY`, after
/// the one check Windows makes before that, of the IRQL
/// (`STATUS_INVALID_LEVEL` above `PASSIVE_LEVEL`). A caller logs the
/// status and goes on without a dump.
///
/// The arguments are the component's name, a bugcheck code and its four
/// parameters, two pointers and flags.
#[allow(clippy::too_many_arguments)]
pub(crate) extern "C" fn DbgkWerCaptureLiveKernelDump(
    _component: *const u16,
    _code: u32,
    _p1: usize,
    _p2: usize,
    _p3: usize,
    _p4: usize,
    _first: *mut c_void,
    _second: *mut c_void,
    _flags: u32,
) -> NTSTATUS {
    if irql::current() != irql::PASSIVE_LEVEL {
        return STATUS_INVALID_LEVEL;
    }
    STATUS_DEVICE_NOT_READY
}

/// `ExIsProcessorFeaturePresent`: returns `1` if `feature` is advertised in
/// `KUSER_SHARED_DATA.ProcessorFeatures`, else `0` (imported by `cdd.dll`).
pub(crate) extern "C" fn ExIsProcessorFeaturePresent(feature: u32) -> u8 {
    crate::kcore::kuser::KuserShared::processor_feature(feature)
}
