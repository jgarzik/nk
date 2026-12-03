//! Questions a driver asks about the system it runs on: the classes of
//! `ZwQuerySystemInformation` that the binaries NK runs ask for, the
//! list of loaded modules, the version, whether the verifier watches a
//! driver, and whether a live dump can be taken.
//!
//! The length rules are `nk_ex::sysinfo`. Buffers are the driver's
//! memory: written field by field through raw pointers, and nothing is
//! written that Windows does not write.

#![allow(non_snake_case)]

use crate::ke::{irql, smp, time};
use crate::mm::user::{LOWEST_USER_ADDRESS, USER_PROBE_ADDRESS};
use crate::{kd, ldr, mm, rtl};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ex::sysinfo::{self as rules, AuxAnswer, Fixed, Origin};
use nk_ntabi::io::{DRIVER_OBJECT, UNICODE_STRING};
use nk_ntabi::status::*;
use nk_ntabi::sysinfo::*;

/// One loaded image as the two module lists report it.
struct Listed {
    base: u64,
    size: u32,
    /// How many hold it loaded: its importers for a library, else one.
    load_count: u16,
    path: [u8; MODULE_PATH_LENGTH],
    file_name: u16,
}

/// The images in memory as Windows lists them: the kernel, then
/// `hal.dll`, then the drivers in the order they were loaded.
///
/// NK has no separate HAL image: `hal.dll` is a second name of the
/// kernel's (its imports bind to the kernel's exports), so it is listed
/// with the kernel's range. An address in that range is the kernel's to
/// whoever takes the first module that contains it.
///
/// `None` without memory for the list: the query fails
/// (`STATUS_INSUFFICIENT_RESOURCES`), having written nothing.
fn listed() -> Option<Vec<Listed>> {
    let modules = ldr::modules()?;
    let mut list = Vec::new();
    list.try_reserve_exact(modules.len() + 1).ok()?;
    for (index, module) in modules.iter().enumerate() {
        // The kernel's own image is the first entered.
        let names: &[(Origin, &[u8])] = if index == 0 {
            &[
                (Origin::System, module.name()),
                (Origin::System, b"hal.dll"),
            ]
        } else {
            &[(Origin::Driver, module.name())]
        };
        for &(origin, name) in names {
            let (path, file_name) = rules::module_path(origin, name);
            list.push(Listed {
                base: module.base,
                size: module.size as u32,
                load_count: if module.library {
                    module.references.min(u32::from(u16::MAX)) as u16
                } else {
                    1
                },
                path,
                file_name,
            });
        }
    }
    Some(list)
}

/// Write a module's path as Windows does: its characters and the
/// terminator, no byte beyond.
///
/// # Safety
/// `to` is writable for `MODULE_PATH_LENGTH` bytes.
unsafe fn write_path(to: *mut u8, path: &[u8; MODULE_PATH_LENGTH]) {
    let length = path.iter().position(|&b| b == 0).unwrap_or(path.len() - 1);
    // SAFETY: per the contract; the terminator is within the field.
    unsafe { core::ptr::copy_nonoverlapping(path.as_ptr(), to, length + 1) };
}

/// Class 5 (`SystemProcessInformation`): snapshot of every live process and its
/// active threads in Windows 10 64-bit `SYSTEM_PROCESS_INFORMATION` +
/// `SYSTEM_THREAD_INFORMATION` layout.
///
/// # Safety
/// `buffer` is writable for `length` bytes; `buffer_orig` is the caller's base
/// pointer corresponding to `buffer`.
unsafe fn process_list(buffer: *mut u8, buffer_orig: *mut u8, length: u32) -> (NTSTATUS, u32) {
    struct ProcSnap {
        pid: u64,
        parent_pid: u64,
        session_id: u32,
        base_priority: i32,
        name: Vec<u16>,
        threads: Vec<u64>,
    }

    let (procs, threads) = crate::ps::cid::snapshot_all();
    let mut entries: Vec<ProcSnap> = Vec::new();
    if entries.try_reserve_exact(procs.len()).is_err() {
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    }
    for p in &procs {
        let ptr = p.as_ptr();
        let raw = ptr.cast::<u8>();
        // SAFETY: `p` holds a live reference to an `EPROCESS`.
        let (pid, parent_pid, session_id, is_sys) = unsafe {
            let pid = raw
                .add(nk_ntabi::process::UNIQUE_PROCESS_ID)
                .cast::<u64>()
                .read();
            let ppid = raw
                .add(nk_ntabi::process::INHERITED_FROM_UNIQUE_PROCESS_ID)
                .cast::<u64>()
                .read();
            let sid = crate::ps::process::PsGetProcessSessionId(ptr);
            let is_sys = ptr == crate::ps::process::system();
            (pid, ppid, sid, is_sys)
        };
        let name: Vec<u16> = if is_sys {
            "System".encode_utf16().collect()
        } else if let Some(st) =
            // SAFETY: `p` keeps `ptr` alive.
            unsafe { crate::ps::process::user_state(ptr) }
        {
            let slice = st.image_path.as_slice();
            let start = slice
                .iter()
                .rposition(|&c| c == u16::from(b'\\'))
                .map_or(0, |i| i + 1);
            slice[start..].to_vec()
        } else {
            let mut name_raw = [0u8; 16];
            // SAFETY: `ptr` is a live `EPROCESS`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    raw.add(nk_ntabi::process::IMAGE_FILE_NAME),
                    name_raw.as_mut_ptr(),
                    15,
                );
            }
            let end = name_raw.iter().position(|&b| b == 0).unwrap_or(15);
            name_raw[..end].iter().map(|&b| u16::from(b)).collect()
        };
        entries.push(ProcSnap {
            pid,
            parent_pid,
            session_id,
            base_priority: 8,
            name,
            threads: Vec::new(),
        });
    }
    entries.sort_unstable_by_key(|e| e.pid);

    for t in &threads {
        let ptr = t.as_ptr().cast::<u8>();
        // SAFETY: `t` holds a live reference to an `ETHREAD`.
        let cid = unsafe {
            ptr.add(nk_ntabi::thread::CID)
                .cast::<[u64; 2]>()
                .read_unaligned()
        };
        if let Ok(idx) = entries.binary_search_by_key(&cid[0], |e| e.pid) {
            entries[idx].threads.push(cid[1]);
        }
    }
    drop(threads);
    drop(procs);

    let proc_hdr = size_of::<SYSTEM_PROCESS_INFORMATION>();
    let thread_sz = size_of::<SYSTEM_THREAD_INFORMATION>();
    let mut total_needed = 0usize;
    for e in &entries {
        let name_bytes = if e.name.is_empty() {
            0
        } else {
            (e.name.len() + 1) * 2
        };
        let sz = (proc_hdr + e.threads.len() * thread_sz + name_bytes).next_multiple_of(8);
        total_needed = total_needed.saturating_add(sz);
    }
    let Ok(needed_u32) = u32::try_from(total_needed) else {
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    };
    if length < needed_u32 {
        return (STATUS_INFO_LENGTH_MISMATCH, needed_u32);
    }
    if total_needed == 0 {
        return (STATUS_SUCCESS, 0);
    }
    // SAFETY: per the contract, `buffer` has at least `total_needed` writable bytes.
    unsafe {
        buffer.write_bytes(0, total_needed);
        let mut offset = 0usize;
        for (idx, e) in entries.iter().enumerate() {
            let name_bytes = if e.name.is_empty() {
                0
            } else {
                (e.name.len() + 1) * 2
            };
            let thread_bytes = e.threads.len() * thread_sz;
            let entry_size = (proc_hdr + thread_bytes + name_bytes).next_multiple_of(8);
            let next_off = if idx + 1 < entries.len() {
                entry_size as u32
            } else {
                0
            };
            let p_out = buffer.add(offset).cast::<SYSTEM_PROCESS_INFORMATION>();
            (&raw mut (*p_out).NextEntryOffset).write_unaligned(next_off);
            (&raw mut (*p_out).NumberOfThreads).write_unaligned(e.threads.len() as u32);
            (&raw mut (*p_out).NumberOfThreadsHighWatermark)
                .write_unaligned(e.threads.len() as u32);
            (&raw mut (*p_out).BasePriority).write_unaligned(e.base_priority);
            (&raw mut (*p_out).UniqueProcessId)
                .write_unaligned(core::ptr::with_exposed_provenance_mut(e.pid as usize));
            (&raw mut (*p_out).InheritedFromUniqueProcessId).write_unaligned(
                core::ptr::with_exposed_provenance_mut(e.parent_pid as usize),
            );
            (&raw mut (*p_out).SessionId).write_unaligned(e.session_id);
            (&raw mut (*p_out).UniqueProcessKey).write_unaligned(e.pid as usize);

            let threads_base = buffer.add(offset + proc_hdr);
            for (ti, &tid) in e.threads.iter().enumerate() {
                let t_out = threads_base
                    .add(ti * thread_sz)
                    .cast::<SYSTEM_THREAD_INFORMATION>();
                (&raw mut (*t_out).UniqueProcess)
                    .write_unaligned(core::ptr::with_exposed_provenance_mut(e.pid as usize));
                (&raw mut (*t_out).UniqueThread)
                    .write_unaligned(core::ptr::with_exposed_provenance_mut(tid as usize));
                (&raw mut (*t_out).Priority).write_unaligned(e.base_priority);
                (&raw mut (*t_out).BasePriority).write_unaligned(e.base_priority);
                (&raw mut (*t_out).ThreadState).write_unaligned(5); // Waiting
            }

            if !e.name.is_empty() {
                let name_off = offset + proc_hdr + thread_bytes;
                let dst_bytes = buffer.add(name_off);
                dst_bytes.copy_from_nonoverlapping(e.name.as_ptr().cast::<u8>(), e.name.len() * 2);
                dst_bytes
                    .add(e.name.len() * 2)
                    .cast::<u16>()
                    .write_unaligned(0);
                let byte_len = (e.name.len() * 2).min(usize::from(u16::MAX)) as u16;
                let max_len = ((e.name.len() + 1) * 2).min(usize::from(u16::MAX)) as u16;
                let _ = crate::svc::capture::write_unicode_string(
                    &raw mut (*p_out).ImageName,
                    UNICODE_STRING {
                        Length: byte_len,
                        MaximumLength: max_len,
                        Buffer: buffer_orig.wrapping_add(name_off).cast::<u16>(),
                    },
                    nk_ntabi::io::KERNEL_MODE,
                );
            }
            offset += entry_size;
        }
    }
    (STATUS_SUCCESS, needed_u32)
}

/// Class 11: the count of loaded modules and as many entries as fit.
/// `Section` and `MappedBase` of an entry are not written, as on
/// Windows. `Flags` is zero: NK keeps no loader flags. `None` without
/// memory to list them.
///
/// # Safety
/// `buffer` is writable for `length` bytes.
unsafe fn modules(buffer: *mut u8, length: u32) -> Option<(NTSTATUS, u32)> {
    let list = listed()?;
    let plan = rules::module_list(list.len() as u32, length);
    // SAFETY: per the contract and the plan: the count if the header
    // fits, and whole entries that fit.
    unsafe {
        if plan.count {
            buffer.cast::<u32>().write_unaligned(list.len() as u32);
        }
        for (index, module) in list.iter().take(plan.entries as usize).enumerate() {
            let entry = buffer
                .add(RTL_PROCESS_MODULES_HEADER)
                .cast::<RTL_PROCESS_MODULE_INFORMATION>()
                .add(index);
            (&raw mut (*entry).ImageBase).write_unaligned(module.base as *mut c_void);
            (&raw mut (*entry).ImageSize).write_unaligned(module.size);
            (&raw mut (*entry).Flags).write_unaligned(0);
            (&raw mut (*entry).LoadOrderIndex).write_unaligned(index as u16);
            (&raw mut (*entry).InitOrderIndex).write_unaligned(0);
            (&raw mut (*entry).LoadCount).write_unaligned(module.load_count);
            (&raw mut (*entry).OffsetToFileName).write_unaligned(module.file_name);
            write_path((&raw mut (*entry).FullPathName).cast(), &module.path);
        }
    }
    let status = if plan.complete {
        STATUS_SUCCESS
    } else {
        STATUS_INFO_LENGTH_MISMATCH
    };
    Some((status, plan.needed))
}

/// Class 77 (`SystemModuleInformationEx`): an array of
/// `RTL_PROCESS_MODULE_INFORMATION_EX` entries followed by a zero `NextOffset`
/// terminator entry.
///
/// # Safety
/// `buffer` is writable for `length` bytes.
unsafe fn modules_ex(buffer: *mut u8, length: u32) -> Option<(NTSTATUS, u32)> {
    let list = listed()?;
    let entry_size = size_of::<RTL_PROCESS_MODULE_INFORMATION_EX>();
    let needed = (list.len() + 1).checked_mul(entry_size)?;
    let needed_u32 = u32::try_from(needed).ok()?;
    if (length as usize) < needed {
        return Some((STATUS_INFO_LENGTH_MISMATCH, needed_u32));
    }
    // SAFETY: per the contract, `buffer` has at least `needed` writable bytes.
    unsafe {
        buffer.write_bytes(0, needed);
        for (index, module) in list.iter().enumerate() {
            let entry = buffer
                .cast::<RTL_PROCESS_MODULE_INFORMATION_EX>()
                .add(index);
            (&raw mut (*entry).NextOffset).write_unaligned(entry_size as u16);
            let base = &raw mut (*entry).BaseInfo;
            (&raw mut (*base).ImageBase).write_unaligned(module.base as *mut c_void);
            (&raw mut (*base).ImageSize).write_unaligned(module.size);
            (&raw mut (*base).Flags).write_unaligned(0);
            (&raw mut (*base).LoadOrderIndex).write_unaligned(index as u16);
            (&raw mut (*base).InitOrderIndex).write_unaligned(0);
            (&raw mut (*base).LoadCount).write_unaligned(module.load_count);
            (&raw mut (*base).OffsetToFileName).write_unaligned(module.file_name);
            write_path((&raw mut (*base).FullPathName).cast(), &module.path);
            (&raw mut (*entry).DefaultBase).write_unaligned(module.base as *mut c_void);
        }
        // Final entry at `list.len()` already has `NextOffset == 0`.
    }
    Some((STATUS_SUCCESS, needed_u32))
}

/// Class 0, written field by field: the bytes between and after the
/// fields stay the caller's.
///
/// # Safety
/// `to` is writable for the structure's size.
unsafe fn basic(to: *mut SYSTEM_BASIC_INFORMATION) {
    let (pages, lowest, highest) = mm::physical_memory();
    let processors = smp::online_count();
    let clamp = |value: u64| value.min(u64::from(u32::MAX)) as u32;
    // SAFETY: per the contract.
    unsafe {
        (&raw mut (*to).Reserved).write_unaligned(0);
        (&raw mut (*to).TimerResolution).write_unaligned(time::KeQueryTimeIncrement());
        (&raw mut (*to).PageSize).write_unaligned(mm::PAGE_SIZE as u32);
        (&raw mut (*to).NumberOfPhysicalPages).write_unaligned(clamp(pages));
        (&raw mut (*to).LowestPhysicalPageNumber).write_unaligned(clamp(lowest));
        (&raw mut (*to).HighestPhysicalPageNumber).write_unaligned(clamp(highest));
        // Windows reserves address space in units of 64 KiB.
        (&raw mut (*to).AllocationGranularity).write_unaligned(0x1_0000);
        (&raw mut (*to).MinimumUserModeAddress).write_unaligned(LOWEST_USER_ADDRESS as usize);
        // The last address below the 64 KiB no-access region that ends
        // the user range.
        (&raw mut (*to).MaximumUserModeAddress).write_unaligned(USER_PROBE_ADDRESS as usize - 1);
        // One group of at most 64 processors, numbered from zero.
        (&raw mut (*to).ActiveProcessorsAffinityMask)
            .write_unaligned(usize::MAX >> (usize::BITS as usize - processors));
        (&raw mut (*to).NumberOfProcessors).write_unaligned(processors as i8);
    }
}

/// `MaxSystemInfoClass` for Windows 10 19045.2006 (`ntkrnlmp.pdb`).
const MAX_SYSTEM_INFO_CLASS: u32 = 228;

/// [`NtQuerySystemInformation`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation):
/// query system-wide information by class.
///
/// Answered: `SystemBasicInformation` (0), `SystemModuleInformation`
/// (11), `SystemKernelDebuggerInformation` (35),
/// `SystemIsolatedUserModeInformation` (165), and
/// `SystemBootEntropyInformation` (0x75). Classes past
/// `MaxSystemInfoClass` (228) return `STATUS_INVALID_INFO_CLASS` without
/// touching `return_length`, as Windows does. Known Windows classes NK
/// does not yet implement stop the system naming the class. Without
/// memory to list modules, class 11 returns `STATUS_INSUFFICIENT_RESOURCES`.
///
/// # Safety
/// `buffer` is writable for `length` bytes, and `return_length` is null
/// or writable.
pub unsafe extern "C" fn NtQuerySystemInformation(
    class: u32,
    buffer: *mut c_void,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if crate::svc::capture::is_user(mode) {
        if let Err(status) =
            crate::svc::capture::probe_read(buffer.addr(), length as usize, 1, mode)
        {
            return status;
        }
        if !return_length.is_null()
            && let Err(status) = crate::svc::capture::probe_read(return_length.addr(), 4, 1, mode)
        {
            return status;
        }
    }
    // For user-mode callers, stage into a kernel copy so no internal helper
    // ever dereferences a user pointer directly. Cap staging length so an
    // unprivileged caller cannot request a multi-gigabyte non-paged pool
    // allocation.
    const MAX_USER_SYSINFO_LEN: u32 = 16 * 1024 * 1024;
    let mut staged = Vec::new();
    let target = if crate::svc::capture::is_user(mode) && length > 0 {
        if length > MAX_USER_SYSINFO_LEN {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        if staged.try_reserve_exact(length as usize).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        staged.resize(length as usize, 0);
        // Preserve caller bytes in padding/input fields (e.g. FirmwareTable).
        // SAFETY: probed above.
        let copied =
            unsafe { crate::svc::capture::copy_from_caller(&mut staged, buffer.cast(), mode) };
        if let Err(status) = copied {
            return status;
        }
        staged.as_mut_ptr()
    } else {
        buffer.cast::<u8>()
    };
    let buffer_orig = buffer.cast::<u8>();
    let buffer = target;
    let fixed = |rule: Fixed, write: &dyn Fn()| {
        let answer = rule.answer(length);
        if answer.fits {
            write();
            (STATUS_SUCCESS, answer.length)
        } else {
            (STATUS_INFO_LENGTH_MISMATCH, answer.length)
        }
    };
    let (status, reported) = match class {
        SYSTEM_BASIC_INFORMATION_CLASS | 62 => fixed(
            Fixed::Exactly(size_of::<SYSTEM_BASIC_INFORMATION>() as u32),
            // SAFETY: per the contract, and the length is the structure's.
            &|| unsafe { basic(buffer.cast()) },
        ),
        SYSTEM_KERNEL_DEBUGGER_INFORMATION_CLASS => fixed(
            Fixed::AtLeast(size_of::<SYSTEM_KERNEL_DEBUGGER_INFORMATION>() as u32),
            &|| {
                // Enabled and present go together: NK's debugger is
                // either there and answering (`debug=on`) or not there.
                let attached = kd::debugger_attached();
                // SAFETY: per the contract; the length is two at least.
                unsafe {
                    buffer.write(u8::from(attached));
                    buffer.add(1).write(u8::from(!attached));
                }
            },
        ),
        SYSTEM_ISOLATED_USER_MODE_INFORMATION_CLASS => fixed(
            Fixed::Exactly(SYSTEM_ISOLATED_USER_MODE_INFORMATION_SIZE as u32),
            &|| {
                // No secure kernel, no hypervisor-enforced code
                // integrity: every bit clear.
                // SAFETY: per the contract; the length is the block's.
                unsafe {
                    buffer.write_bytes(0, SYSTEM_ISOLATED_USER_MODE_INFORMATION_SIZE);
                }
            },
        ),
        SYSTEM_HYPERVISOR_INFORMATION_CLASS => {
            if crate::ke::thread::previous_mode() != nk_ntabi::io::KERNEL_MODE {
                (STATUS_ACCESS_DENIED, 0)
            } else if length == SYSTEM_HYPERVISOR_INFORMATION_SIZE as u32 {
                // No Hyper-V enlightenments active (`HvlQueryEnlightenmentInfo`).
                // SAFETY: per the contract; the length is 16 bytes.
                unsafe { buffer.write_bytes(0, SYSTEM_HYPERVISOR_INFORMATION_SIZE) };
                (STATUS_SUCCESS, SYSTEM_HYPERVISOR_INFORMATION_SIZE as u32)
            } else {
                (STATUS_INFO_LENGTH_MISMATCH, 0)
            }
        }
        SYSTEM_CODEINTEGRITY_INFORMATION_CLASS => {
            if length != 8 {
                (STATUS_INFO_LENGTH_MISMATCH, 8)
            } else {
                // Report `SYSTEM_CODEINTEGRITY_INFORMATION { Length: 8, CodeIntegrityOptions: 0 }`:
                // `win32kbase!Win32kBaseDriverEntry` requires `NT_SUCCESS` from class 103.
                // SAFETY: per the contract; length is 8 bytes.
                unsafe {
                    buffer.cast::<u32>().write_unaligned(8);
                    buffer.add(4).cast::<u32>().write_unaligned(0);
                }
                (STATUS_SUCCESS, 8)
            }
        }
        // `SystemCodeIntegrityPolicyInformation` (164): 32-byte
        // `SYSTEM_CODEINTEGRITYPOLICY_INFORMATION` queried by `combase.dll`
        // (`CoInitializeSecurity` in `svchost.exe`). Zeroed = no CI/HVCI
        // lockdown policy active.
        164 => {
            if length != 32 {
                (STATUS_INFO_LENGTH_MISMATCH, 32)
            } else {
                // SAFETY: per the contract; length is 32 bytes.
                unsafe { buffer.write_bytes(0, 32) };
                (STATUS_SUCCESS, 32)
            }
        }
        // `SystemProcessorBrandString` (105): NUL-terminated ASCII processor
        // brand string queried by `acpi.sys` once `CentralProcessor\0` exists.
        105 => {
            let brand = crate::arch::PROCESSOR_BRAND;
            let needed = brand.len() as u32;
            if length < needed {
                (STATUS_INFO_LENGTH_MISMATCH, needed)
            } else {
                // SAFETY: `buffer` has at least `brand.len()` writable bytes.
                unsafe { core::ptr::copy_nonoverlapping(brand.as_ptr(), buffer, brand.len()) };
                (STATUS_SUCCESS, needed)
            }
        }
        SYSTEM_BOOT_GRAPHICS_INFORMATION_CLASS => {
            if let Err(st) = require_set_privilege(nk_se::token::SE_TCB_PRIVILEGE, mode) {
                (st, 0)
            } else {
                let size = SYSTEM_BOOT_GRAPHICS_INFORMATION_SIZE as u32;
                if length != size {
                    (STATUS_INFO_LENGTH_MISMATCH, size)
                } else if let Some(fb) = super::bootgfx::framebuffer() {
                    let info = SYSTEM_BOOT_GRAPHICS_INFORMATION {
                        FrameBuffer: fb.phys as i64,
                        Width: fb.width,
                        Height: fb.height,
                        PixelStride: fb.stride,
                        Flags: 0,
                        Format: fb.format,
                        DisplayRotation: 0,
                    };
                    // SAFETY: `buffer` is writable for `SYSTEM_BOOT_GRAPHICS_INFORMATION_SIZE` bytes.
                    unsafe {
                        buffer
                            .cast::<SYSTEM_BOOT_GRAPHICS_INFORMATION>()
                            .write_unaligned(info);
                    }
                    (STATUS_SUCCESS, size)
                } else {
                    // No boot graphics framebuffer (`BgkQueryBootGraphicsInformation`).
                    (STATUS_UNSUCCESSFUL, size)
                }
            }
        }
        SYSTEM_POOL_ZEROING_INFORMATION_CLASS => fixed(Fixed::Exactly(1), &|| {
            // NK's pool supports zeroing (`ExAllocatePool2` / `alloc_zeroed`).
            // SAFETY: per the contract; the length is 1 byte.
            unsafe { buffer.write(1) };
        }),
        SYSTEM_FIRMWARE_TABLE_INFORMATION_CLASS => {
            // SAFETY: per the contract.
            let (status, reported) = unsafe { super::firmware::query_table(buffer, length) };
            if !staged.is_empty()
                && let Err(err) =
                    // SAFETY: probed above.
                    unsafe {
                        crate::svc::capture::copy_to_caller(buffer_orig, &staged, mode)
                    }
            {
                return err;
            }
            if let Some(reported) = reported
                && !return_length.is_null()
                && let Err(err) =
                    // SAFETY: per the contract; fault-protected for `UserMode`.
                    unsafe { crate::svc::capture::write(return_length, reported, mode) }
            {
                return err;
            }
            return status;
        }
        SYSTEM_BOOT_ENTROPY_INFORMATION_CLASS => {
            if crate::svc::capture::is_user(mode) {
                return STATUS_ACCESS_DENIED;
            }
            let size = SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE as u32;
            if length == size {
                // SAFETY: per the contract; the length is the block's.
                (unsafe { super::entropy::query(buffer) }, size)
            } else {
                (STATUS_INFO_LENGTH_MISMATCH, size)
            }
        }
        // SAFETY: per the contract.
        SYSTEM_MODULE_INFORMATION_CLASS => match unsafe { modules(buffer, length) } {
            Some(answer) => answer,
            None => return STATUS_INSUFFICIENT_RESOURCES,
        },
        // SAFETY: per the contract.
        SYSTEM_MODULE_INFORMATION_EX_CLASS => match unsafe { modules_ex(buffer, length) } {
            Some(answer) => answer,
            None => return STATUS_INSUFFICIENT_RESOURCES,
        },
        // `SystemProcessorInformation` (1) & `SystemEmulationProcessorInformation` (63): 12 bytes.
        1 | 63 => fixed(Fixed::Exactly(12), &|| {
            // SAFETY: per the contract; length is 12 bytes.
            unsafe {
                buffer
                    .cast::<u16>()
                    .write_unaligned(crate::arch::PROCESSOR_ARCHITECTURE);
                buffer.add(2).cast::<u16>().write_unaligned(6); // ProcessorLevel
                buffer.add(4).cast::<u16>().write_unaligned(0); // ProcessorRevision
                buffer
                    .add(6)
                    .cast::<u16>()
                    .write_unaligned(smp::online_count() as u16);
                buffer.add(8).cast::<u32>().write_unaligned(0);
            }
        }),
        // `SystemNumaProcessorMap` (55): `HighestNodeNumber = 0`, 1 node with `smp::online()`.
        55 => {
            if length < 8 {
                (STATUS_INFO_LENGTH_MISMATCH, 16)
            } else {
                // SAFETY: `buffer` is writable for `length` bytes.
                unsafe {
                    buffer.write_bytes(0, length as usize);
                    if length >= 16 {
                        buffer.add(8).cast::<u64>().write_unaligned(smp::online());
                    }
                }
                (STATUS_SUCCESS, length.min(16))
            }
        }
        // `SystemHypervisorSharedPageInformation` (197): no hypervisor shared page.
        197 => (STATUS_NOT_IMPLEMENTED, 0),
        // `SystemFeatureConfiguration*` (210, 211): feature staging not present.
        210 | 211 => (STATUS_NOT_IMPLEMENTED, 0),
        // `SystemPerformanceInformation` (2): 312+ bytes (Windows 10 `SYSTEM_PERFORMANCE_INFORMATION`).
        2 => fixed(Fixed::AtLeast(312), &|| {
            let free = crate::mm::free_frame_count() as u32;
            // SAFETY: per the contract; `length >= 312`.
            unsafe {
                buffer.write_bytes(0, length as usize);
                buffer.add(0x2C).cast::<u32>().write_unaligned(free); // AvailablePages
                buffer
                    .add(0x34)
                    .cast::<u32>()
                    .write_unaligned(free.max(0x10000)); // CommitLimit
            }
        }),
        // `SystemTimeOfDayInformation` (3): up to 48 bytes.
        3 => {
            let max = 48u32;
            let n = length.min(max) as usize;
            let now = time::system_time();
            let boot = now.saturating_sub(time::interrupt_time());
            let mut raw = [0u8; 48];
            raw[0..8].copy_from_slice(&boot.to_le_bytes());
            raw[8..16].copy_from_slice(&now.to_le_bytes());
            // SAFETY: `buffer` is writable for `length >= n` bytes.
            unsafe { core::ptr::copy_nonoverlapping(raw.as_ptr(), buffer, n) };
            (STATUS_SUCCESS, n as u32)
        }
        // `SystemRangeStartInformation` (50): 8-byte canonical system start.
        50 => fixed(Fixed::Exactly(8), &|| {
            // SAFETY: per the contract; length is 8 bytes.
            unsafe {
                buffer.cast::<u64>().write_unaligned(nk_bootinfo::HHDM_BASE);
            }
        }),
        // `SystemFlushInformation` (192): 32 bytes (`ProcessorCacheFlushSize = 64`).
        192 => fixed(Fixed::Exactly(32), &|| {
            // SAFETY: per the contract; length is 32 bytes.
            unsafe {
                buffer.write_bytes(0, 32);
                buffer.add(4).cast::<u32>().write_unaligned(64);
            }
        }),
        // `SystemKernelVaShadowInformation` (196) & `SystemSpeculationControlInformation` (201): 4 bytes zero.
        196 | 201 => fixed(Fixed::Exactly(4), &|| {
            // SAFETY: per the contract; length is 4 bytes.
            unsafe { buffer.write_bytes(0, 4) };
        }),
        // `SystemTimeZoneInformation` (44): 172 bytes UTC (`Bias = 0`).
        44 => fixed(Fixed::Exactly(172), &|| {
            // SAFETY: per the contract; length is 172 bytes.
            unsafe { buffer.write_bytes(0, 172) };
        }),
        // `SystemBootEnvironmentInformation` (90): 32 bytes (`FirmwareTypeUefi = 2`).
        90 => fixed(Fixed::Exactly(32), &|| {
            // SAFETY: per the contract; length is 32 bytes.
            unsafe {
                buffer.write_bytes(0, 32);
                buffer.add(16).cast::<u32>().write_unaligned(2); // FirmwareTypeUefi
            }
        }),
        // `SystemErrorPortTimeouts` (115): 8 bytes (`StartTimeout`, `CommTimeout`).
        115 => fixed(Fixed::Exactly(8), &|| {
            // SAFETY: per the contract; length is 8 bytes.
            unsafe { buffer.write_bytes(0, 8) };
        }),
        // `SystemProcessorFeaturesInformation` (154): 32 bytes zero.
        154 => fixed(Fixed::Exactly(32), &|| {
            // SAFETY: per the contract; length is 32 bytes.
            unsafe { buffer.write_bytes(0, 32) };
        }),
        // `SystemProcessInformation` (5): snapshot of all live processes and their threads.
        SYSTEM_PROCESS_INFORMATION_CLASS => {
            // SAFETY: `buffer` is staged/probed for `length` bytes.
            unsafe { process_list(buffer, buffer_orig, length) }
        }
        // `SystemFlagsInformation` (9): 4-byte `NtGlobalFlag` (0).
        9 => fixed(Fixed::Exactly(4), &|| {
            // SAFETY: per the contract; length is 4 bytes.
            unsafe { buffer.write_bytes(0, 4) };
        }),
        // `SystemPageFileInformation` (18): linked list of active paging files.
        SYSTEM_PAGEFILE_INFORMATION_CLASS => {
            let files = crate::mm::pagefile::query_info();
            if files.is_empty() {
                (STATUS_SUCCESS, 0)
            } else {
                let hdr_size = size_of::<SYSTEM_PAGEFILE_INFORMATION>();
                let mut total_needed = 0usize;
                for pf in &files {
                    let name_max_bytes = (pf.name.len() + 1).saturating_mul(2);
                    let entry_size = (hdr_size + name_max_bytes).next_multiple_of(8);
                    total_needed = total_needed.saturating_add(entry_size);
                }
                let Ok(needed_u32) = u32::try_from(total_needed) else {
                    return STATUS_INSUFFICIENT_RESOURCES;
                };
                if length < needed_u32 {
                    (STATUS_INFO_LENGTH_MISMATCH, needed_u32)
                } else {
                    // SAFETY: `buffer` has at least `total_needed` writable bytes
                    // (staged kernel buffer for `UserMode`, caller buffer for `KernelMode`).
                    unsafe {
                        buffer.write_bytes(0, total_needed);
                        let mut offset = 0usize;
                        for (idx, pf) in files.iter().enumerate() {
                            let name_bytes = pf.name.len().saturating_mul(2);
                            let name_max_bytes = name_bytes.saturating_add(2);
                            let entry_size = (hdr_size + name_max_bytes).next_multiple_of(8);
                            let next_off = if idx + 1 < files.len() {
                                entry_size as u32
                            } else {
                                0
                            };
                            let entry = buffer.add(offset).cast::<SYSTEM_PAGEFILE_INFORMATION>();
                            (&raw mut (*entry).NextEntryOffset).write_unaligned(next_off);
                            (&raw mut (*entry).TotalSize).write_unaligned(pf.total_pages);
                            (&raw mut (*entry).TotalInUse).write_unaligned(pf.used_pages);
                            (&raw mut (*entry).PeakUsage).write_unaligned(pf.peak_used_pages);
                            let dst_name_local = buffer.add(offset + hdr_size).cast::<u16>();
                            if !pf.name.is_empty() {
                                dst_name_local
                                    .copy_from_nonoverlapping(pf.name.as_ptr(), pf.name.len());
                            }
                            dst_name_local.add(pf.name.len()).write_unaligned(0);
                            let caller_name_ptr =
                                buffer_orig.wrapping_add(offset + hdr_size).cast::<u16>();
                            let _ = crate::svc::capture::write_unicode_string(
                                &raw mut (*entry).PageFileName,
                                UNICODE_STRING {
                                    Length: name_bytes.min(usize::from(u16::MAX)) as u16,
                                    MaximumLength: name_max_bytes.min(usize::from(u16::MAX)) as u16,
                                    Buffer: caller_name_ptr,
                                },
                                nk_ntabi::io::KERNEL_MODE,
                            );
                            offset += entry_size;
                        }
                    }
                    (STATUS_SUCCESS, needed_u32)
                }
            }
        }
        // `SystemMemoryListInformation` (80): 176-byte page-list counts.
        80 => fixed(Fixed::Exactly(176), &|| {
            let free = crate::mm::free_frame_count();
            // SAFETY: per the contract; length is 176 bytes.
            unsafe {
                buffer.write_bytes(0, 176);
                buffer.add(8).cast::<u64>().write_unaligned(free); // FreePageCount
            }
        }),
        // `SystemEdidInformation` (156): UEFI GOP EDID block (128 bytes).
        // QEMU `-vga std` does not supply a firmware EDID block; Windows returns
        // `STATUS_NOT_FOUND` (`ExpQuerySystemInformation` -> `BgkQueryEdidInformation`).
        156 => {
            if length < 0x80 {
                (STATUS_INFO_LENGTH_MISMATCH, 0x80)
            } else {
                (STATUS_NOT_FOUND, 0)
            }
        }
        // `SystemVhdBootInformation` (157): 8 bytes zero (`OsVhdBoot = FALSE`).
        157 => fixed(Fixed::AtLeast(8), &|| {
            // SAFETY: per the contract; length >= 8 bytes.
            unsafe { buffer.write_bytes(0, length as usize) };
        }),
        // `SystemMemoryPartitionInformation` / boot partition info (184): 24 bytes zero.
        184 => fixed(Fixed::Exactly(24), &|| {
            // SAFETY: per the contract; length is 24 bytes.
            unsafe { buffer.write_bytes(0, 24) };
        }),
        // `SystemCrashDumpStateInformation` (34): crash dump disabled.
        34 => fixed(Fixed::AtLeast(1), &|| {
            // SAFETY: per the contract; `length >= 1`.
            unsafe { buffer.write_bytes(0, length as usize) };
        }),
        // `SystemObjectSecurityMode` (70): 4-byte `SeObjectSecurityMode` (0 = default).
        70 => fixed(Fixed::Exactly(4), &|| {
            // SAFETY: per the contract; length is 4 bytes.
            unsafe { buffer.write_bytes(0, 4) };
        }),
        // `SystemProcessIdInformation` (88): look up a process's NT image path by PID.
        88 => {
            if length != 24 {
                (STATUS_INFO_LENGTH_MISMATCH, 24)
            } else {
                // SAFETY: `buffer` is staged/probed for 24 bytes.
                let (pid, max_len, dst_buf) = unsafe {
                    let pid = buffer.cast::<usize>().read_unaligned();
                    let us = buffer
                        .add(8)
                        .cast::<nk_ntabi::io::UNICODE_STRING>()
                        .read_unaligned();
                    (pid, us.MaximumLength, us.Buffer)
                };
                let mut proc_ptr: *mut crate::ps::process::Process = core::ptr::null_mut();
                // SAFETY: `proc_ptr` is a writable stack slot.
                let st = unsafe {
                    crate::ps::cid::PsLookupProcessByProcessId(
                        core::ptr::with_exposed_provenance_mut(pid),
                        &raw mut proc_ptr,
                    )
                };
                if st < 0 {
                    (st, 0)
                } else {
                    let units: Vec<u16> = if proc_ptr == crate::ps::process::system() {
                        Vec::new()
                    } else if let Some(state) =
                        // SAFETY: `proc_ptr` is referenced by `PsLookupProcessByProcessId`.
                        unsafe { crate::ps::process::user_state(proc_ptr) }
                    {
                        state.image_path.clone()
                    } else {
                        Vec::new()
                    };
                    // SAFETY: release reference taken by `PsLookupProcessByProcessId`.
                    unsafe { crate::ob::object::dereference(proc_ptr.cast()) };
                    let byte_len = units.len() * 2;
                    if byte_len > u16::MAX as usize {
                        (STATUS_NAME_TOO_LONG, 0)
                    } else if usize::from(max_len) < byte_len {
                        // Windows reports required length in `ImageName.MaximumLength`
                        // (offset +10) and zeroes `ImageName.Length` (offset +8).
                        // SAFETY: `buffer` is 24 bytes writable.
                        unsafe {
                            buffer.add(8).cast::<u16>().write_unaligned(0);
                            buffer
                                .add(10)
                                .cast::<u16>()
                                .write_unaligned(byte_len as u16);
                        }
                        (STATUS_INFO_LENGTH_MISMATCH, 24)
                    } else if byte_len > 0 && dst_buf.is_null() {
                        (STATUS_INVALID_PARAMETER, 0)
                    } else {
                        let copy_res = if byte_len > 0 {
                            // SAFETY: `units` holds `byte_len` valid initialized bytes.
                            let bytes = unsafe {
                                core::slice::from_raw_parts(units.as_ptr().cast::<u8>(), byte_len)
                            };
                            // SAFETY: fault-protected copy to caller's `ImageName.Buffer`.
                            unsafe {
                                crate::svc::capture::copy_to_caller(dst_buf.cast(), bytes, mode)
                            }
                        } else {
                            Ok(())
                        };
                        match copy_res {
                            Ok(()) => {
                                // SAFETY: `buffer` is 24 bytes writable.
                                unsafe {
                                    buffer.add(8).cast::<u16>().write_unaligned(byte_len as u16);
                                }
                                (STATUS_SUCCESS, 24)
                            }
                            Err(err) => (err, 0),
                        }
                    }
                }
            }
        }
        // `SystemBasicPerformanceInformation` (123): 24 bytes (`AvailablePages`,
        // `CommittedPages`, `CommitLimit`).
        123 => fixed(Fixed::Exactly(24), &|| {
            let free = crate::mm::free_frame_count();
            // SAFETY: per the contract; length is 24 bytes.
            unsafe {
                buffer.cast::<u64>().write_unaligned(free);
                buffer.add(8).cast::<u64>().write_unaligned(0);
                buffer
                    .add(16)
                    .cast::<u64>()
                    .write_unaligned(free.max(0x10000));
            }
        }),
        // `SystemSecureBootInformation` (145): 2 bytes (`Enabled = 0, Capable = 0`).
        145 => fixed(Fixed::Exactly(2), &|| {
            // SAFETY: per the contract; length is 2 bytes.
            unsafe { buffer.write_bytes(0, 2) };
        }),
        // `SystemKernelDebuggerInformationEx` (149): 3 bytes (`Allowed = 0, Enabled = 0, Present = 0`).
        149 => fixed(Fixed::Exactly(3), &|| {
            // SAFETY: per the contract; length is 3 bytes.
            unsafe { buffer.write_bytes(0, 3) };
        }),
        // `SystemLeapSecondInformation` (206): 8 bytes zero (`Enabled = 0, Flags = 0`).
        206 => fixed(Fixed::Exactly(8), &|| {
            // SAFETY: per the contract; length is 8 bytes.
            unsafe { buffer.write_bytes(0, 8) };
        }),
        // `SystemFlags2Information` (207) & `SystemSecurityModelInformation` (208): 4 bytes zero.
        207 | 208 => fixed(Fixed::Exactly(4), &|| {
            // SAFETY: per the contract; length is 4 bytes.
            unsafe { buffer.write_bytes(0, 4) };
        }),
        // `SystemMemoryUsageInformation` (182): 56 bytes (7 x `u64`:
        // `TotalPhysicalBytes`, `AvailableBytes`, `ResidentAvailableBytes`,
        // `CommittedBytes`, `SharedCommittedBytes`, `CommitLimitBytes`,
        // `PeakCommitmentBytes`).
        182 => fixed(Fixed::Exactly(56), &|| {
            let (total_pages, _, _) = mm::physical_memory();
            let free_pages = crate::mm::free_frame_count();
            let total_bytes = total_pages.saturating_mul(mm::PAGE_SIZE as u64);
            let avail_bytes = free_pages.saturating_mul(mm::PAGE_SIZE as u64);
            let committed_bytes = total_bytes.saturating_sub(avail_bytes);
            // SAFETY: per the contract; length is 56 bytes.
            unsafe {
                buffer.cast::<u64>().write_unaligned(total_bytes);
                buffer.add(8).cast::<u64>().write_unaligned(avail_bytes);
                buffer.add(16).cast::<u64>().write_unaligned(avail_bytes);
                buffer
                    .add(24)
                    .cast::<u64>()
                    .write_unaligned(committed_bytes);
                buffer.add(32).cast::<u64>().write_unaligned(0);
                buffer.add(40).cast::<u64>().write_unaligned(total_bytes);
                buffer
                    .add(48)
                    .cast::<u64>()
                    .write_unaligned(committed_bytes);
            }
        }),
        // `SystemBigPoolInformation`, `SystemSessionPoolTagInformation`, `SystemCoverageInformation`,
        // `SystemPlatformBinaryInformation`, `SystemMemoryTopologyInformation`,
        // `SystemSecureBootPolicyInformation`, `SystemBootMetadataInformation`,
        // `SystemVmGenerationCountInformation`, `SystemWriteConstraintInformation`: not present on NK.
        66 | 67 | 95 | 133 | 138 | 143 | 150 | 161 | 195 => (STATUS_NOT_SUPPORTED, 0),
        c if c >= MAX_SYSTEM_INFO_CLASS => return STATUS_INVALID_INFO_CLASS,
        other if crate::svc::capture::is_user(mode) => {
            if kd::trace_miss() {
                let pid = crate::ps::process::PsGetCurrentProcessId().addr();
                kd::print(format_args!(
                    "ex: NtQuerySystemInformation(class={other}, len={length}) unimplemented for user pid={pid}\n"
                ));
            }
            (STATUS_NOT_IMPLEMENTED, 0)
        }
        other => kd::bugcheck(format_args!(
            "NtQuerySystemInformation: NK does not implement information class {other}"
        )),
    };
    if !staged.is_empty()
        && let Err(err) =
            // SAFETY: probed above.
            unsafe { crate::svc::capture::copy_to_caller(buffer_orig, &staged, mode) }
    {
        return err;
    }
    if !return_length.is_null()
        && let Err(err) =
            // SAFETY: per the contract; fault-protected for `UserMode`.
            unsafe { crate::svc::capture::write(return_length, reported, mode) }
    {
        return err;
    }
    status
}

/// `RtlQueryModuleInformation`, which the WDK's auxiliary library
/// (`AuxKlibQueryModuleInformation`) calls: the loaded modules, each as
/// its base alone (`size_per_module` 8) or as `AUX_MODULE_EXTENDED_INFO`
/// (0x110). With no buffer, the length needed. Without memory to list
/// them, `STATUS_INSUFFICIENT_RESOURCES`, and nothing is written.
///
/// # Safety
/// `information_length` is readable and writable; `buffer` is null or
/// writable for the length stated there.
pub unsafe extern "C" fn RtlQueryModuleInformation(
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
    let answer = rules::aux_modules(list.len() as u32, size_per_module, buffer.addr(), given);
    let (status, length) = match answer {
        AuxAnswer::BadSize => return STATUS_INVALID_PARAMETER_2,
        AuxAnswer::Misaligned => return STATUS_INVALID_PARAMETER_3,
        AuxAnswer::Needed(length) => (STATUS_SUCCESS, length),
        AuxAnswer::TooSmall(length) => (STATUS_BUFFER_TOO_SMALL, length),
        AuxAnswer::Written(length) => {
            for (index, module) in list.iter().enumerate() {
                // SAFETY: per the contract and the answer: the buffer
                // holds every module at this size, and is aligned.
                unsafe {
                    let entry = buffer
                        .cast::<u8>()
                        .add(index * size_per_module as usize)
                        .cast::<AUX_MODULE_EXTENDED_INFO>();
                    (&raw mut (*entry).ImageBase).write(module.base as *mut c_void);
                    if size_per_module == rules::AUX_EXTENDED {
                        (&raw mut (*entry).ImageSize).write(module.size);
                        (&raw mut (*entry).FileNameOffset).write(module.file_name);
                        (&raw mut (*entry).FullPathName).write(module.path);
                    }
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
pub unsafe extern "C" fn PsGetVersion(
    major: *mut u32,
    minor: *mut u32,
    build: *mut u32,
    csd_version: *mut UNICODE_STRING,
) -> u8 {
    let (major_version, minor_version, build_number) = rtl::VERSION;
    // SAFETY: per the contract.
    unsafe {
        if !major.is_null() {
            major.write_unaligned(major_version);
        }
        if !minor.is_null() {
            minor.write_unaligned(minor_version);
        }
        if !build.is_null() {
            build.write_unaligned(build_number & 0xFFFF);
        }
        if !csd_version.is_null() {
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
pub extern "C" fn MmIsDriverVerifying(_driver: *mut DRIVER_OBJECT) -> u32 {
    0
}

/// [`MmIsDriverVerifyingByAddress`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisdriververifyingbyaddress):
/// NK has no Driver Verifier, so no address is being verified.
pub extern "C" fn MmIsDriverVerifyingByAddress(_address: *mut c_void) -> u32 {
    0
}

/// `MmIsDriverSuspectForVerifier`: NK has no Driver Verifier.
pub extern "C" fn MmIsDriverSuspectForVerifier(_driver: *mut DRIVER_OBJECT) -> u32 {
    0
}

/// [`MmIsThisAnNtAsSystem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisthisanntassystem):
/// `FALSE` (NK reports `VER_NT_WORKSTATION`, matching `KUSER_SHARED_DATA.NtProductType = 1`).
pub extern "C" fn MmIsThisAnNtAsSystem() -> u8 {
    0
}

/// [`MmIsVerifierEnabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisverifierenabled):
/// `STATUS_NOT_SUPPORTED`, with no flags: NK has no driver verifier.
/// That is Windows' answer with its verifier off.
///
/// # Safety
/// `verifier_flags` is null or writable.
pub unsafe extern "C" fn MmIsVerifierEnabled(verifier_flags: *mut u32) -> NTSTATUS {
    if !verifier_flags.is_null() {
        // SAFETY: per the contract.
        unsafe { verifier_flags.write_unaligned(0) };
    }
    STATUS_NOT_SUPPORTED
}

/// [`MmAddVerifierThunks`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmaddverifierthunks):
/// `STATUS_NOT_SUPPORTED`, Windows' answer with its verifier off: the
/// thunks are not looked at.
pub extern "C" fn MmAddVerifierThunks(_thunk_buffer: *mut c_void, _size: u32) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

/// `ExIsSoftBoot` (exported, not documented): whether the system was
/// started by a soft restart, with the firmware skipped. NK is always
/// started by firmware.
pub extern "C" fn ExIsSoftBoot() -> u8 {
    0
}

/// [`MmIsAddressValid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisaddressvalid):
/// whether reading the address would not fault: whether it is mapped,
/// as the processor reads its page tables. Callable at any IRQL.
pub extern "C" fn MmIsAddressValid(virtual_address: *const c_void) -> u8 {
    let address = virtual_address.addr() as u64;
    // An address is 48 bits, sign-extended, on both architectures: one
    // that is not names nothing, whatever a walk of the tables with its
    // low bits would find.
    let canonical = ((address as i64) << 16) >> 16 == address as i64;
    u8::from(canonical && crate::mm::map::physical(address).is_some())
}

#[cfg(feature = "selftest")]
/// The answers of a system with no driver verifier, started by
/// firmware; and which addresses are valid.
pub fn answers_test() -> Result<(), &'static str> {
    let mut flags = 7u32;
    // SAFETY: a local.
    let status = unsafe { MmIsVerifierEnabled(&raw mut flags) };
    // SAFETY: null is allowed.
    let none = unsafe { MmIsVerifierEnabled(core::ptr::null_mut()) };
    if (status, flags, none) != (STATUS_NOT_SUPPORTED, 0, STATUS_NOT_SUPPORTED)
        || MmAddVerifierThunks(core::ptr::null_mut(), 0) != STATUS_NOT_SUPPORTED
    {
        return Err("the driver verifier is not reported as off");
    }
    if ExIsSoftBoot() != 0 {
        return Err("ExIsSoftBoot says the firmware was skipped");
    }
    let here = (&raw const flags).cast::<c_void>();
    let code = answers_test as *const c_void;
    if MmIsAddressValid(here) != 1 || MmIsAddressValid(code) != 1 {
        return Err("MmIsAddressValid says the stack or the kernel's code is not mapped");
    }
    // Address zero, and the hole between the halves of the address
    // space, are never mapped.
    let hole = core::ptr::without_provenance::<c_void>(0x0000_8000_0000_0000);
    if MmIsAddressValid(core::ptr::null()) != 0 || MmIsAddressValid(hole) != 0 {
        return Err("MmIsAddressValid says an address nothing maps is valid");
    }
    crate::svc::self_test()?;
    Ok(())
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
pub extern "C" fn DbgkWerCaptureLiveKernelDump(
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
pub extern "C" fn ExIsProcessorFeaturePresent(feature: u32) -> u8 {
    if feature >= 64 {
        return 0;
    }
    const KUSD_BASE: usize = 0xFFFF_F780_0000_0000;
    const SHARED_PROCESSOR_FEATURES: usize = 0x274;
    let ptr = core::ptr::with_exposed_provenance::<u8>(
        KUSD_BASE + SHARED_PROCESSOR_FEATURES + feature as usize,
    );
    // SAFETY: `KUSER_SHARED_DATA` is mapped at `KUSD_BASE` on all targets.
    unsafe { ptr.read_volatile() }
}

/// Require `privilege` when the caller is in `UserMode`.
fn require_set_privilege(luid: u64, mode: i8) -> Result<(), NTSTATUS> {
    if !crate::svc::capture::is_user(mode) {
        return Ok(());
    }
    let ok = crate::se::access::SeSinglePrivilegeCheck(
        nk_ntabi::se::LUID {
            LowPart: luid as u32,
            HighPart: (luid >> 32) as i32,
        },
        mode,
    );
    if ok == 0 {
        return Err(STATUS_PRIVILEGE_NOT_HELD);
    }
    Ok(())
}

/// `NtSetSystemInformation` / `ZwSetSystemInformation`: set system information
/// of one class.
///
/// Kernel-pointer classes (`0x83`, `26`, `27`, `54`, and firmware table
/// handler registration `0x4B`) are restricted to `KernelMode`. Privileged
/// user-mode classes (`38`, `39`, `47`, `48`, `82`) check the corresponding
/// Windows privilege and capture user buffers via `svc::capture`.
///
/// # Safety
/// `information` is null or readable/writable for `length` bytes matching
/// `PreviousMode`; for kernel-pointer classes it holds valid kernel pointers.
pub unsafe extern "C" fn NtSetSystemInformation(
    class: u32,
    information: *mut c_void,
    length: u32,
) -> NTSTATUS {
    use nk_ntabi::sysinfo::{
        SYSTEM_ENTROPY_INTERRUPT_TIMING_INFORMATION_CLASS, SYSTEM_ENTROPY_TIMING_INFORMATION,
        SYSTEM_GDI_DRIVER_INFORMATION, SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS,
        SYSTEM_THREAD_CID_PRIORITY_INFORMATION,
    };

    let mode = crate::svc::capture::mode();
    let is_user = crate::svc::capture::is_user(mode);

    if class == SYSTEM_ENTROPY_INTERRUPT_TIMING_INFORMATION_CLASS {
        if is_user {
            return STATUS_ACCESS_DENIED;
        }
        if information.is_null()
            || length as usize != size_of::<SYSTEM_ENTROPY_TIMING_INFORMATION>()
        {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: kernel-mode buffer of the exact structure length.
        let request = unsafe {
            information
                .cast::<SYSTEM_ENTROPY_TIMING_INFORMATION>()
                .read_unaligned()
        };
        // SAFETY: per the contract, the driver's routines.
        return unsafe {
            crate::ke::entropy::register(
                request.EntropyRoutine.addr(),
                request.InitializationRoutine.addr(),
                request.InitializationContext.addr(),
            )
        };
    }
    // `SystemExtendServiceTableInformation` (38 / `0x26`): `smss.exe` loads
    // `\SystemRoot\System32\win32k.sys` (and initializes it per session).
    if class == 38 {
        if let Err(st) = require_set_privilege(nk_se::token::SE_LOAD_DRIVER_PRIVILEGE, mode) {
            return st;
        }
        if information.is_null() || length as usize != size_of::<nk_ntabi::io::UNICODE_STRING>() {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: per the contract; `capture_unicode_string` probes user pointers.
        let wide = match unsafe {
            crate::svc::capture::capture_unicode_string(information.cast(), mode)
        } {
            Ok(v) if !v.is_empty() => v,
            Ok(_) => return STATUS_INVALID_PARAMETER,
            Err(st) => return st,
        };
        let path = alloc::string::String::from_utf16_lossy(&wide);
        return crate::io::driver::load_or_reinit_extended_service(&path);
    }
    // `SystemCrashDumpStateInformation` (34): `smss.exe` reports paging-file
    // crash-dump readiness; NK does not write crash dumps.
    if class == 34 {
        return STATUS_NOT_SUPPORTED;
    }
    // `SystemLoadGdiDriverInformation` (26 / `0x1A`) and
    // `SystemLoadGdiDriverInSystemSpace` (54 / `0x36`): kernel-only GDI / Win32k
    // helper image loader (`hidparse.sys`, `cdd.dll`, etc.); writes raw kernel
    // image pointers back into `SYSTEM_GDI_DRIVER_INFORMATION`.
    if class == 26 || class == 54 {
        if is_user {
            return STATUS_ACCESS_DENIED;
        }
        if information.is_null() || length as usize != size_of::<SYSTEM_GDI_DRIVER_INFORMATION>() {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let info_ptr = information.cast::<SYSTEM_GDI_DRIVER_INFORMATION>();
        let mut section: *mut c_void = core::ptr::null_mut();
        let mut base: *mut c_void = core::ptr::null_mut();
        // Class 26 (`SystemLoadGdiDriverInformation`) loads into session space;
        // class 54 (`SystemLoadGdiDriverInSystemSpace`) loads into system space.
        let load_flags = if class == 26 { 1 } else { 0 };
        // SAFETY: `info_ptr` is a valid kernel `SYSTEM_GDI_DRIVER_INFORMATION`
        // accessed strictly via raw pointers (`RUST-1`).
        let driver_name_ptr = unsafe { &raw const (*info_ptr).DriverName };
        // SAFETY: `driver_name_ptr` points to a valid kernel `UNICODE_STRING`.
        let st = unsafe {
            crate::mm::MmLoadSystemImage(
                driver_name_ptr,
                core::ptr::null(),
                core::ptr::null(),
                load_flags,
                &raw mut section,
                &raw mut base,
            )
        };
        if !base.is_null() && (nt_success(st) || st == STATUS_IMAGE_ALREADY_LOADED) {
            let base_addr = base.addr() as u64;
            let meta = crate::ldr::with_module_view(base_addr, |module, image| {
                if module.base != base_addr {
                    return None;
                }
                let entry_va = nk_pe::image_headers(image)
                    .ok()
                    .filter(|h| h.entry_rva != 0)
                    .map(|h| module.base + u64::from(h.entry_rva));
                let export_va = (module.exports.rva != 0 && module.exports.size != 0)
                    .then_some(module.base + u64::from(module.exports.rva));
                Some((entry_va, export_va, module.size as u32))
            })
            .flatten();
            // SAFETY: `info_ptr` is a writable kernel `SYSTEM_GDI_DRIVER_INFORMATION`.
            unsafe {
                (&raw mut (*info_ptr).ImageAddress).write_unaligned(base);
                (&raw mut (*info_ptr).SectionPointer).write_unaligned(section);
                if let Some((entry_va, export_va, img_len)) = meta {
                    if let Some(ev) = entry_va {
                        (&raw mut (*info_ptr).EntryPoint)
                            .write_unaligned(core::ptr::with_exposed_provenance_mut(ev as usize));
                    }
                    if let Some(xv) = export_va {
                        (&raw mut (*info_ptr).ExportSectionPointer)
                            .write_unaligned(core::ptr::with_exposed_provenance_mut(xv as usize));
                    }
                    (&raw mut (*info_ptr).ImageLength).write_unaligned(img_len);
                }
            }
        }
        if crate::kd::trace_miss() {
            // SAFETY: `driver_name_ptr` is a valid kernel `UNICODE_STRING`.
            let units = unsafe { crate::rtl::copy_unicode(driver_name_ptr) };
            let name = alloc::string::String::from_utf16_lossy(&units);
            // SAFETY: `info_ptr` is readable.
            let img_addr = unsafe { (&raw const (*info_ptr).ImageAddress).read_unaligned() };
            crate::kd::print(format_args!(
                "gdi-load: class={class} {name} -> {st:#x} base={img_addr:p}\n",
            ));
        }
        return st;
    }
    // `SystemUnloadGdiDriverInformation` (27 / `0x1B`): kernel-only unload of
    // an image loaded via class 26 / 54.
    if class == 27 {
        if is_user {
            return STATUS_ACCESS_DENIED;
        }
        if information.is_null() || length as usize != size_of::<*mut c_void>() {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: kernel-mode buffer holds a `SectionPointer`.
        let section = unsafe { information.cast::<*mut c_void>().read_unaligned() };
        // SAFETY: `section` came from class 26 / 54 (or is null).
        return unsafe { crate::mm::MmUnloadSystemImage(section) };
    }
    // `SystemThreadPriorityClientIdInformation` (82 / `0x52`): set a thread's
    // base priority by `CLIENT_ID` (used by `win32kbase`/`win32kfull` and
    // privileged services).
    if class == 82 {
        if let Err(st) = require_set_privilege(nk_se::token::SE_INC_BASE_PRIORITY_PRIVILEGE, mode) {
            return st;
        }
        if information.is_null()
            || length as usize != size_of::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>()
        {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: fault-protected read of `SYSTEM_THREAD_CID_PRIORITY_INFORMATION`.
        let req = match unsafe {
            crate::svc::capture::read(
                information.cast::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>(),
                mode,
            )
        } {
            Ok(r) => r,
            Err(st) => return st,
        };
        let mut thread_ptr: *mut crate::ke::thread::Thread = core::ptr::null_mut();
        // SAFETY: local output pointer.
        let st = unsafe {
            crate::ps::cid::PsLookupThreadByThreadId(req.ClientId.UniqueThread, &raw mut thread_ptr)
        };
        if nt_success(st) && !thread_ptr.is_null() {
            // SAFETY: `thread_ptr` is a referenced `ETHREAD`.
            unsafe {
                crate::ke::thread::KeSetPriorityThread(thread_ptr, req.Priority);
                crate::ob::object::dereference(thread_ptr.cast());
            }
        }
        return st;
    }
    // `SystemConsoleInformation` (132 / `0x84`): `kernelbase!ConsoleAllocate`
    // requests that `ConDrv` be demand-started via SCM (`io::service::start`),
    // falling back to the standard driver path only when a minimal test hive
    // omits a `Services\ConDrv` key. Require `SeTcbPrivilege` or
    // `SeLoadDriverPrivilege` in `UserMode` (`SEC-10`).
    if class == 132 {
        if is_user
            && require_set_privilege(nk_se::token::SE_TCB_PRIVILEGE, mode).is_err()
            && require_set_privilege(nk_se::token::SE_LOAD_DRIVER_PRIVILEGE, mode).is_err()
        {
            return STATUS_PRIVILEGE_NOT_HELD;
        }
        return match crate::io::service::start("ConDrv") {
            Ok(_) | Err(crate::io::service::ServiceError::Running) => STATUS_SUCCESS,
            Err(crate::io::service::ServiceError::NoKey) => crate::io::driver::load_demand_service(
                "ConDrv",
                "\\SystemRoot\\System32\\drivers\\condrv.sys",
            ),
            Err(e) => e.status(),
        };
    }
    // `SystemPrioritySeperation` (39 / `0x27`): `winsrvext.dll` sets the
    // foreground quantum boost separation.
    if class == 39 {
        if let Err(st) = require_set_privilege(nk_se::token::SE_TCB_PRIVILEGE, mode) {
            return st;
        }
        if information.is_null() || length != 4 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: probe caller's 4-byte input buffer.
        if let Err(st) = unsafe { crate::svc::capture::read(information.cast::<u32>(), mode) } {
            return st;
        }
        return STATUS_SUCCESS;
    }
    // `SystemSessionCreate` (47 / `0x2F`): `smss.exe` creates a new session,
    // attaches itself to it, and receives the assigned `SessionId`.
    if class == 47 {
        if let Err(st) = require_set_privilege(nk_se::token::SE_TCB_PRIVILEGE, mode) {
            return st;
        }
        if information.is_null() || length != 4 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let sid = crate::ps::session::alloc_session_id();
        let proc_body = crate::ps::process::PsGetCurrentProcess();
        // SAFETY: `proc_body` is live.
        let assign_st = unsafe { crate::ps::session::set_process_session(proc_body.cast(), sid) };
        if !nk_ntabi::status::nt_success(assign_st) {
            return assign_st;
        }
        // SAFETY: per the contract; fault-protected for `UserMode`.
        let st = unsafe { crate::svc::capture::write(information.cast::<u32>(), sid, mode) };
        if let Err(st) = st {
            return st;
        }
        return STATUS_SUCCESS;
    }
    // `SystemSessionDetach` (48 / `0x30`): `smss.exe` detaches from a session
    // after starting its initial processes, releasing its `process_refs` pin.
    if class == 48 {
        if let Err(st) = require_set_privilege(nk_se::token::SE_TCB_PRIVILEGE, mode) {
            return st;
        }
        let proc_body = crate::ps::process::PsGetCurrentProcess();
        if !proc_body.is_null() {
            // SAFETY: `proc_body` is live.
            unsafe { crate::ps::session::detach_process_session(proc_body.cast()) };
        }
        return STATUS_SUCCESS;
    }
    // `SystemSuperfetchInformation` (79 / `0x4F`): Superfetch/ReadyBoost is
    // not active on NK.
    if class == 79 {
        return STATUS_NOT_SUPPORTED;
    }
    if class == SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS {
        if is_user {
            return STATUS_ACCESS_DENIED;
        }
        // SAFETY: kernel-mode caller per check above.
        return unsafe { super::firmware::register_provider(information, length) };
    }
    if is_user {
        if crate::kd::trace_miss() {
            crate::kd::print(format_args!(
                "ex: NtSetSystemInformation(class={class}) unimplemented for user\n"
            ));
        }
        return STATUS_INVALID_INFO_CLASS;
    }
    crate::kd::bugcheck(format_args!(
        "ZwSetSystemInformation: NK does not implement information class {class}"
    ));
}

pub use crate::svc::zw::ZwSetSystemInformation;
