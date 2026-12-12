//! Questions a driver asks about the system it runs on: the classes of
//! `ZwQuerySystemInformation` that the binaries NK runs ask for, the
//! list of loaded modules, the version, whether the verifier watches a
//! driver, and whether a live dump can be taken.
//!
//! The length rules are `nk_executive::sysinfo`. `query_system_information`
//! builds its answer into a kernel staging slice and copies back through
//! `UserInOutBuf` (only `RtlQueryModuleInformation` writes directly into
//! the caller's kernel buffer); nothing is written that Windows does not
//! write.

#![allow(non_snake_case)]

use crate::kcore::{irql, smp, time};
use crate::memory::user::{LOWEST_USER_ADDRESS, USER_PROBE_ADDRESS};
use crate::syscall::capture::{Requestor, UserInOutBuf, UserOut};
use crate::{debug, loader, memory, rtl};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::offset_of;
use nk_executive::sysinfo::{self as rules, AuxAnswer, Fixed, Origin};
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
    let modules = loader::modules()?;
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
                size: u32::try_from(module.size).unwrap_or(u32::MAX),
                load_count: if module.library {
                    u16::try_from(module.references).unwrap_or(u16::MAX)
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

/// Write a little-endian integer into `buf[off..]` safely.
#[inline]
fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_i64(buf: &mut [u8], off: usize, v: i64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_usize(buf: &mut [u8], off: usize, v: usize) {
    buf[off..off + size_of::<usize>()].copy_from_slice(&v.to_le_bytes());
}

/// Narrow a compile-time struct/constant size to `u32`.
#[expect(clippy::cast_possible_truncation, reason = "asserted to fit in u32")]
const fn size_u32(n: usize) -> u32 {
    assert!(n <= u32::MAX as usize);
    n as u32
}

/// Convert a 64-bit virtual address to `usize` on this 64-bit kernel.
#[expect(clippy::cast_possible_truncation, reason = "64-bit target")]
#[inline]
const fn u64_to_usize(v: u64) -> usize {
    v as usize
}

/// Write a module's path as Windows does: its characters and the
/// terminator, no byte beyond.
fn write_path(to: &mut [u8], path: &[u8; MODULE_PATH_LENGTH]) {
    let length = path.iter().position(|&b| b == 0).unwrap_or(path.len() - 1);
    to[..=length].copy_from_slice(&path[..=length]);
}

/// Class 5 (`SystemProcessInformation`): snapshot of every live process and its
/// active threads in Windows 10 64-bit `SYSTEM_PROCESS_INFORMATION` +
/// `SYSTEM_THREAD_INFORMATION` layout.
fn process_list(out: &mut [u8], buffer_orig_addr: usize, length: u32) -> (NTSTATUS, u32) {
    struct ProcSnap {
        pid: u64,
        parent_pid: u64,
        session_id: u32,
        base_priority: i32,
        name: Vec<u16>,
        threads: Vec<u64>,
    }

    let (procs, threads) = crate::process::cid::snapshot_all();
    let mut entries: Vec<ProcSnap> = Vec::new();
    if entries.try_reserve_exact(procs.len()).is_err() {
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    }
    for p in &procs {
        let pid = p.pid();
        let parent_pid = p.parent_pid();
        let session_id = p.session_id_opt().unwrap_or(0);
        let is_sys = p.is_system();
        let name: Vec<u16> = if is_sys {
            let Ok(v) = crate::rt::try_clone_slice(&[
                u16::from(b'S'),
                u16::from(b'y'),
                u16::from(b's'),
                u16::from(b't'),
                u16::from(b'e'),
                u16::from(b'm'),
            ]) else {
                return (STATUS_INSUFFICIENT_RESOURCES, 0);
            };
            v
        } else if let Some(st) = p.user_state() {
            let slice = st.image_path.as_slice();
            let start = slice
                .iter()
                .rposition(|&c| c == u16::from(b'\\'))
                .map_or(0, |i| i + 1);
            let Ok(v) = crate::rt::try_clone_slice(&slice[start..]) else {
                return (STATUS_INSUFFICIENT_RESOURCES, 0);
            };
            v
        } else {
            let name_raw = p.image_file_name();
            let end = name_raw
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_raw.len());
            let Ok(mut v) = crate::rt::try_vec_with_capacity::<u16>(end) else {
                return (STATUS_INSUFFICIENT_RESOURCES, 0);
            };
            for &b in &name_raw[..end] {
                v.push(u16::from(b));
            }
            v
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
        let cid = t.cid();
        if let Ok(idx) = entries.binary_search_by_key(&cid[0], |e| e.pid)
            && crate::rt::try_push(&mut entries[idx].threads, cid[1]).is_err()
        {
            return (STATUS_INSUFFICIENT_RESOURCES, 0);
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
    if length < needed_u32 || out.len() < total_needed {
        return (STATUS_INFO_LENGTH_MISMATCH, needed_u32);
    }
    if total_needed == 0 {
        return (STATUS_SUCCESS, 0);
    }
    out[..total_needed].fill(0);
    let mut offset = 0usize;
    for (idx, e) in entries.iter().enumerate() {
        let name_bytes = if e.name.is_empty() {
            0
        } else {
            (e.name.len() + 1) * 2
        };
        let thread_bytes = e.threads.len() * thread_sz;
        let entry_size = (proc_hdr + thread_bytes + name_bytes).next_multiple_of(8);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "entry_size and thread count are bounded by checked total_needed <= u32::MAX"
        )]
        let (next_off, thread_count) = (
            if idx + 1 < entries.len() {
                entry_size as u32
            } else {
                0
            },
            e.threads.len() as u32,
        );
        let p = &mut out[offset..offset + proc_hdr];
        put_u32(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, NextEntryOffset),
            next_off,
        );
        put_u32(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, NumberOfThreads),
            thread_count,
        );
        put_u32(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, NumberOfThreadsHighWatermark),
            thread_count,
        );
        put_i32(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, BasePriority),
            e.base_priority,
        );
        put_u64(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, UniqueProcessId),
            e.pid,
        );
        put_u64(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, InheritedFromUniqueProcessId),
            e.parent_pid,
        );
        put_u32(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, SessionId),
            e.session_id,
        );
        put_u64(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, UniqueProcessKey),
            e.pid,
        );

        let threads_base = offset + proc_hdr;
        for (ti, &tid) in e.threads.iter().enumerate() {
            let t = &mut out[threads_base + ti * thread_sz..threads_base + (ti + 1) * thread_sz];
            put_u64(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, UniqueProcess),
                e.pid,
            );
            put_u64(t, offset_of!(SYSTEM_THREAD_INFORMATION, UniqueThread), tid);
            put_i32(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, Priority),
                e.base_priority,
            );
            put_i32(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, BasePriority),
                e.base_priority,
            );
            put_u32(t, offset_of!(SYSTEM_THREAD_INFORMATION, ThreadState), 5); // Waiting
        }

        if !e.name.is_empty() {
            let name_off = offset + proc_hdr + thread_bytes;
            let raw_name = nk_pod::as_bytes_slice(&e.name);
            out[name_off..name_off + raw_name.len()].copy_from_slice(raw_name);
            put_u16(out, name_off + raw_name.len(), 0);
            let byte_len = u16::try_from(e.name.len() * 2).unwrap_or(u16::MAX);
            let max_len = u16::try_from((e.name.len() + 1) * 2).unwrap_or(u16::MAX);
            let us_off = offset + offset_of!(SYSTEM_PROCESS_INFORMATION, ImageName);
            put_u16(out, us_off + offset_of!(UNICODE_STRING, Length), byte_len);
            put_u16(
                out,
                us_off + offset_of!(UNICODE_STRING, MaximumLength),
                max_len,
            );
            put_usize(
                out,
                us_off + offset_of!(UNICODE_STRING, Buffer),
                buffer_orig_addr.wrapping_add(name_off),
            );
        }
        offset += entry_size;
    }
    (STATUS_SUCCESS, needed_u32)
}

/// Class 11: the count of loaded modules and as many entries as fit.
/// `Section` and `MappedBase` of an entry are not written, as on
/// Windows. `Flags` is zero: NK keeps no loader flags. `None` without
/// memory to list them.
fn modules(out: &mut [u8]) -> Option<(NTSTATUS, u32, usize)> {
    let list = listed()?;
    let length = u32::try_from(out.len()).unwrap_or(u32::MAX);
    let count = u32::try_from(list.len()).unwrap_or(u32::MAX);
    let plan = rules::module_list(count, length);
    if plan.count {
        put_u32(out, 0, count);
    }
    let entry_size = size_of::<RTL_PROCESS_MODULE_INFORMATION>();
    for (index, module) in list.iter().take(plan.entries as usize).enumerate() {
        let base = RTL_PROCESS_MODULES_HEADER + index * entry_size;
        let e = &mut out[base..base + entry_size];
        put_u64(
            e,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, ImageBase),
            module.base,
        );
        put_u32(
            e,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, ImageSize),
            module.size,
        );
        put_u32(e, offset_of!(RTL_PROCESS_MODULE_INFORMATION, Flags), 0);
        put_u16(
            e,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, LoadOrderIndex),
            u16::try_from(index).unwrap_or(u16::MAX),
        );
        put_u16(
            e,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, InitOrderIndex),
            0,
        );
        put_u16(
            e,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, LoadCount),
            module.load_count,
        );
        put_u16(
            e,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, OffsetToFileName),
            module.file_name,
        );
        let path_off = offset_of!(RTL_PROCESS_MODULE_INFORMATION, FullPathName);
        write_path(
            &mut e[path_off..path_off + MODULE_PATH_LENGTH],
            &module.path,
        );
    }
    let written = if plan.entries > 0 {
        RTL_PROCESS_MODULES_HEADER + (plan.entries as usize) * entry_size
    } else if plan.count {
        size_of::<u32>()
    } else {
        0
    };
    let status = if plan.complete {
        STATUS_SUCCESS
    } else {
        STATUS_INFO_LENGTH_MISMATCH
    };
    Some((status, plan.needed, written))
}

/// Class 77 (`SystemModuleInformationEx`): an array of
/// `RTL_PROCESS_MODULE_INFORMATION_EX` entries followed by a zero `NextOffset`
/// terminator entry.
fn modules_ex(out: &mut [u8], length: u32) -> Option<(NTSTATUS, u32)> {
    let list = listed()?;
    let entry_size = size_of::<RTL_PROCESS_MODULE_INFORMATION_EX>();
    let needed = (list.len() + 1).checked_mul(entry_size)?;
    let needed_u32 = u32::try_from(needed).ok()?;
    if (length as usize) < needed || out.len() < needed {
        return Some((STATUS_INFO_LENGTH_MISMATCH, needed_u32));
    }
    out[..needed].fill(0);
    let base_info_off = offset_of!(RTL_PROCESS_MODULE_INFORMATION_EX, BaseInfo);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "RTL_PROCESS_MODULE_INFORMATION_EX fits in u16"
    )]
    let next_offset = entry_size as u16;
    for (index, module) in list.iter().enumerate() {
        let off = index * entry_size;
        let e = &mut out[off..off + entry_size];
        put_u16(
            e,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION_EX, NextOffset),
            next_offset,
        );
        let b = &mut e[base_info_off..base_info_off + size_of::<RTL_PROCESS_MODULE_INFORMATION>()];
        put_u64(
            b,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, ImageBase),
            module.base,
        );
        put_u32(
            b,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, ImageSize),
            module.size,
        );
        put_u32(b, offset_of!(RTL_PROCESS_MODULE_INFORMATION, Flags), 0);
        put_u16(
            b,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, LoadOrderIndex),
            u16::try_from(index).unwrap_or(u16::MAX),
        );
        put_u16(
            b,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, InitOrderIndex),
            0,
        );
        put_u16(
            b,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, LoadCount),
            module.load_count,
        );
        put_u16(
            b,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION, OffsetToFileName),
            module.file_name,
        );
        let path_off = offset_of!(RTL_PROCESS_MODULE_INFORMATION, FullPathName);
        write_path(
            &mut b[path_off..path_off + MODULE_PATH_LENGTH],
            &module.path,
        );
        put_u64(
            e,
            offset_of!(RTL_PROCESS_MODULE_INFORMATION_EX, DefaultBase),
            module.base,
        );
    }
    // Final entry at `list.len()` already has `NextOffset == 0`.
    Some((STATUS_SUCCESS, needed_u32))
}

/// Class 0, written field by field: the bytes between and after the
/// fields stay the caller's.
fn basic(to: &mut [u8]) {
    let (pages, lowest, highest) = memory::physical_memory();
    let clamp = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
    put_u32(to, offset_of!(SYSTEM_BASIC_INFORMATION, Reserved), 0);
    put_u32(
        to,
        offset_of!(SYSTEM_BASIC_INFORMATION, TimerResolution),
        time::time_increment(),
    );
    put_u32(
        to,
        offset_of!(SYSTEM_BASIC_INFORMATION, PageSize),
        const { size_u32(memory::PAGE_SIZE) },
    );
    put_u32(
        to,
        offset_of!(SYSTEM_BASIC_INFORMATION, NumberOfPhysicalPages),
        clamp(pages),
    );
    put_u32(
        to,
        offset_of!(SYSTEM_BASIC_INFORMATION, LowestPhysicalPageNumber),
        clamp(lowest),
    );
    put_u32(
        to,
        offset_of!(SYSTEM_BASIC_INFORMATION, HighestPhysicalPageNumber),
        clamp(highest),
    );
    // Windows reserves address space in units of 64 KiB.
    put_u32(
        to,
        offset_of!(SYSTEM_BASIC_INFORMATION, AllocationGranularity),
        0x1_0000,
    );
    put_u64(
        to,
        offset_of!(SYSTEM_BASIC_INFORMATION, MinimumUserModeAddress),
        LOWEST_USER_ADDRESS,
    );
    // The last address below the 64 KiB no-access region that ends
    // the user range.
    put_u64(
        to,
        offset_of!(SYSTEM_BASIC_INFORMATION, MaximumUserModeAddress),
        USER_PROBE_ADDRESS - 1,
    );
    // Group 0 processors and affinity mask (legacy Windows `SYSTEM_BASIC_INFORMATION`).
    let g0_mask = smp::online_group(0);
    let g0_count = smp::active_processor_count(0);
    put_usize(
        to,
        offset_of!(SYSTEM_BASIC_INFORMATION, ActiveProcessorsAffinityMask),
        crate::rt::usize_from_u64(g0_mask),
    );
    to[offset_of!(SYSTEM_BASIC_INFORMATION, NumberOfProcessors)] =
        u8::try_from(g0_count).unwrap_or(u8::MAX);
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
pub(crate) fn query_system_information(
    rq: &Requestor<'_>,
    class: u32,
    caller_buffer: UserInOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if rq.is_user() {
        caller_buffer.probe_read(length as usize, 1)?;
        if !return_length.is_null() {
            return_length.probe_read(1)?;
        }
    }
    // Always stage into a kernel `Vec<u8>` so no internal helper ever holds or
    // dereferences a raw caller pointer, preserving caller bytes in
    // padding and in/out request headers (e.g. `SystemBasicInformation`,
    // `SystemFirmwareTableInformation`, `SystemProcessIdInformation`). Cap
    // user-mode staging length so Ring 3 cannot request a multi-gigabyte pool block.
    const MAX_SYSINFO_LEN: u32 = 16 * 1024 * 1024;
    let buffer_orig_addr = caller_buffer.addr();
    let (mut staged, mut caller_out) = if length > 0 {
        if rq.is_user() && length > MAX_SYSINFO_LEN {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        caller_buffer.capture_for_write(length as usize)?
    } else {
        (Vec::new(), caller_buffer.into_out())
    };
    let fixed = |out: &mut [u8], rule: Fixed, write: &dyn Fn(&mut [u8])| {
        let answer = rule.answer(length);
        if answer.fits {
            write(out);
            (STATUS_SUCCESS, answer.length)
        } else {
            (STATUS_INFO_LENGTH_MISMATCH, answer.length)
        }
    };
    let (status, reported) = match class {
        SYSTEM_BASIC_INFORMATION_CLASS | 62 => fixed(
            &mut staged,
            Fixed::Exactly(const { size_u32(size_of::<SYSTEM_BASIC_INFORMATION>()) }),
            &basic,
        ),
        // Windows 10 19045.2006 accepts any buffer of at least one ULONG.
        SYSTEM_RECOMMENDED_SHARED_DATA_ALIGNMENT_CLASS => {
            fixed(&mut staged, Fixed::AtLeast(4), &|out| {
                put_u32(out, 0, super::rundown::CACHE_LINE);
            })
        }
        SYSTEM_KERNEL_DEBUGGER_INFORMATION_CLASS => fixed(
            &mut staged,
            Fixed::AtLeast(const { size_u32(size_of::<SYSTEM_KERNEL_DEBUGGER_INFORMATION>()) }),
            &|out| {
                // Enabled and present go together: NK's debugger is
                // either there and answering (`debug=on`) or not there.
                let attached = debug::debugger_attached();
                out[0] = u8::from(attached);
                out[1] = u8::from(!attached);
            },
        ),
        SYSTEM_ISOLATED_USER_MODE_INFORMATION_CLASS => fixed(
            &mut staged,
            Fixed::Exactly(const { size_u32(SYSTEM_ISOLATED_USER_MODE_INFORMATION_SIZE) }),
            &|out| {
                // No secure kernel, no hypervisor-enforced code
                // integrity: every bit clear.
                out[..SYSTEM_ISOLATED_USER_MODE_INFORMATION_SIZE].fill(0);
            },
        ),
        SYSTEM_HYPERVISOR_INFORMATION_CLASS => {
            const HV_SIZE: u32 = size_u32(SYSTEM_HYPERVISOR_INFORMATION_SIZE);
            if rq.is_user() {
                (STATUS_ACCESS_DENIED, 0)
            } else if length == HV_SIZE {
                // No Hyper-V enlightenments active (`HvlQueryEnlightenmentInfo`).
                staged[..SYSTEM_HYPERVISOR_INFORMATION_SIZE].fill(0);
                (STATUS_SUCCESS, HV_SIZE)
            } else {
                (STATUS_INFO_LENGTH_MISMATCH, 0)
            }
        }
        SYSTEM_CODEINTEGRITY_INFORMATION_CLASS => {
            if length != 8 {
                (STATUS_INFO_LENGTH_MISMATCH, 8)
            } else {
                // Report live `SYSTEM_CODEINTEGRITY_INFORMATION` (`Length = 8`,
                // `CodeIntegrityOptions` from `security::ci`).
                put_u32(&mut staged, 0, 8);
                put_u32(
                    &mut staged,
                    4,
                    crate::security::ci::code_integrity_options(),
                );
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
                staged[..32].fill(0);
                (STATUS_SUCCESS, 32)
            }
        }
        // `SystemProcessorBrandString` (105): NUL-terminated ASCII processor
        // brand string queried by `acpi.sys` once `CentralProcessor\0` exists.
        105 => {
            let brand = crate::arch::PROCESSOR_BRAND;
            let needed = const { size_u32(crate::arch::PROCESSOR_BRAND.len()) };
            if length < needed {
                (STATUS_INFO_LENGTH_MISMATCH, needed)
            } else {
                staged[..brand.len()].copy_from_slice(brand);
                (STATUS_SUCCESS, needed)
            }
        }
        SYSTEM_BOOT_GRAPHICS_INFORMATION_CLASS => {
            if let Err(st) = require_set_privilege(nk_security::token::SE_TCB_PRIVILEGE, rq) {
                (st, 0)
            } else {
                let size = const { size_u32(SYSTEM_BOOT_GRAPHICS_INFORMATION_SIZE) };
                if length != size {
                    (STATUS_INFO_LENGTH_MISMATCH, size)
                } else if let Some(fb) = super::bootgfx::framebuffer() {
                    let out = &mut staged[..SYSTEM_BOOT_GRAPHICS_INFORMATION_SIZE];
                    out.fill(0);
                    put_i64(
                        out,
                        offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, FrameBuffer),
                        fb.phys as i64,
                    );
                    put_u32(
                        out,
                        offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, Width),
                        fb.width,
                    );
                    put_u32(
                        out,
                        offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, Height),
                        fb.height,
                    );
                    put_u32(
                        out,
                        offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, PixelStride),
                        fb.stride,
                    );
                    put_u32(out, offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, Flags), 0);
                    put_u32(
                        out,
                        offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, Format),
                        fb.format,
                    );
                    put_u32(
                        out,
                        offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, DisplayRotation),
                        0,
                    );
                    (STATUS_SUCCESS, size)
                } else {
                    // No boot graphics framebuffer (`BgkQueryBootGraphicsInformation`).
                    (STATUS_UNSUCCESSFUL, size)
                }
            }
        }
        SYSTEM_POOL_ZEROING_INFORMATION_CLASS => fixed(&mut staged, Fixed::Exactly(1), &|out| {
            // NK's pool supports zeroing (`ExAllocatePool2` / `alloc_zeroed`).
            out[0] = 1;
        }),
        SYSTEM_FIRMWARE_TABLE_INFORMATION_CLASS => {
            let (status, reported) = super::firmware::query_table(&mut staged);
            let write_len = if nt_success(status) {
                reported.map_or(staged.len(), |r| (r as usize).min(staged.len()))
            } else if status == STATUS_BUFFER_TOO_SMALL {
                16usize.min(staged.len())
            } else {
                0
            };
            if write_len > 0 {
                caller_out.copy_from_slice(&staged[..write_len])?;
            }
            if let Some(reported) = reported {
                return_length.write_opt(reported)?;
            }
            return NtSuccess::from_status(status);
        }
        SYSTEM_BOOT_ENTROPY_INFORMATION_CLASS => {
            if rq.is_user() {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            let size = const { size_u32(SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE) };
            if let Ok(exact) =
                <&mut [u8; SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE]>::try_from(staged.as_mut_slice())
            {
                (super::entropy::query(Some(exact)), size)
            } else {
                (STATUS_INFO_LENGTH_MISMATCH, size)
            }
        }
        SYSTEM_MODULE_INFORMATION_CLASS => match modules(&mut staged) {
            Some((status, reported, written)) => {
                let copy_len = written.min(staged.len());
                if copy_len > 0 {
                    caller_out.copy_from_slice(&staged[..copy_len])?;
                }
                return_length.write_opt(reported)?;
                return NtSuccess::from_status(status);
            }
            None => return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)),
        },
        SYSTEM_MODULE_INFORMATION_EX_CLASS => match modules_ex(&mut staged, length) {
            Some(answer) => answer,
            None => return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)),
        },
        // `SystemProcessorInformation` (1) & `SystemEmulationProcessorInformation` (63): 12 bytes.
        1 | 63 => fixed(&mut staged, Fixed::Exactly(12), &|out| {
            put_u16(out, 0, crate::arch::PROCESSOR_ARCHITECTURE);
            put_u16(out, 2, 6); // ProcessorLevel
            put_u16(out, 4, 0); // ProcessorRevision
            put_u16(
                out,
                6,
                u16::try_from(smp::online_count()).unwrap_or(u16::MAX),
            );
            put_u32(out, 8, 0);
        }),
        // `SystemNumaProcessorMap` (55): `HighestNodeNumber` + one 64-bit
        // within-group affinity mask per active NUMA node (1:1 with groups).
        55 => {
            let highest = smp::highest_node_number();
            let nodes = usize::from(highest) + 1;
            let needed = u32::try_from(8 + nodes * 8).unwrap_or(u32::MAX);
            if length < 8 {
                (STATUS_INFO_LENGTH_MISMATCH, needed)
            } else {
                staged.fill(0);
                put_u32(&mut staged, 0, u32::from(highest));
                for node in 0..=highest {
                    let off = 8 + usize::from(node) * 8;
                    if staged.len() >= off + 8 {
                        put_u64(&mut staged, off, smp::online_group(node));
                    }
                }
                (STATUS_SUCCESS, length.min(needed))
            }
        }
        // `SystemHypervisorSharedPageInformation` (197): no hypervisor shared page.
        197 => (STATUS_NOT_IMPLEMENTED, 0),
        // `SystemFeatureConfiguration*` (210, 211): feature staging not present.
        210 | 211 => (STATUS_NOT_IMPLEMENTED, 0),
        // `SystemPerformanceInformation` (2): 312+ bytes (Windows 10 `SYSTEM_PERFORMANCE_INFORMATION`).
        2 => fixed(&mut staged, Fixed::AtLeast(312), &|out| {
            let free = u32::try_from(crate::memory::free_frame_count()).unwrap_or(u32::MAX);
            out.fill(0);
            put_u32(out, 0x2C, free); // AvailablePages
            put_u32(out, 0x34, free.max(0x10000)); // CommitLimit
        }),
        // `SystemTimeOfDayInformation` (3): up to 48 bytes.
        3 => {
            let max = 48u32;
            let n = length.min(max);
            let now = time::system_time();
            let boot = now.saturating_sub(time::interrupt_time());
            let mut raw = [0u8; 48];
            raw[0..8].copy_from_slice(&boot.to_le_bytes());
            raw[8..16].copy_from_slice(&now.to_le_bytes());
            staged[..n as usize].copy_from_slice(&raw[..n as usize]);
            (STATUS_SUCCESS, n)
        }
        // `SystemRangeStartInformation` (50): 8-byte canonical system start.
        50 => fixed(&mut staged, Fixed::Exactly(8), &|out| {
            put_u64(out, 0, nk_bootinfo::HHDM_BASE);
        }),
        // `SystemFlushInformation` (192): 32 bytes (`ProcessorCacheFlushSize = 64`).
        192 => fixed(&mut staged, Fixed::Exactly(32), &|out| {
            out[..32].fill(0);
            put_u32(out, 4, 64);
        }),
        // `SystemKernelVaShadowInformation` (196) & `SystemSpeculationControlInformation` (201): 4 bytes zero.
        196 | 201 => fixed(&mut staged, Fixed::Exactly(4), &|out| {
            out[..4].fill(0);
        }),
        // `SystemTimeZoneInformation` (44): 172 bytes UTC (`Bias = 0`).
        44 => fixed(&mut staged, Fixed::Exactly(172), &|out| {
            out[..172].fill(0);
        }),
        // `SystemBootEnvironmentInformation` (90): 32 bytes (`FirmwareTypeUefi = 2`).
        90 => fixed(&mut staged, Fixed::Exactly(32), &|out| {
            out[..32].fill(0);
            put_u32(out, 16, 2); // FirmwareTypeUefi
        }),
        // `SystemErrorPortTimeouts` (115): 8 bytes (`StartTimeout`, `CommTimeout`).
        115 => fixed(&mut staged, Fixed::Exactly(8), &|out| {
            out[..8].fill(0);
        }),
        // `SystemProcessorFeaturesInformation` (154): 32 bytes zero.
        154 => fixed(&mut staged, Fixed::Exactly(32), &|out| {
            out[..32].fill(0);
        }),
        // `SystemProcessInformation` (5): snapshot of all live processes and their threads.
        SYSTEM_PROCESS_INFORMATION_CLASS => process_list(&mut staged, buffer_orig_addr, length),
        // `SystemFlagsInformation` (9): 4-byte `NtGlobalFlag` (0).
        9 => fixed(&mut staged, Fixed::Exactly(4), &|out| {
            out[..4].fill(0);
        }),
        // `SystemPageFileInformation` (18): linked list of active paging files.
        SYSTEM_PAGEFILE_INFORMATION_CLASS => {
            let files = crate::memory::pagefile::query_info();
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
                    return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                };
                if length < needed_u32 {
                    (STATUS_INFO_LENGTH_MISMATCH, needed_u32)
                } else {
                    staged[..total_needed].fill(0);
                    let mut offset = 0usize;
                    for (idx, pf) in files.iter().enumerate() {
                        let name_bytes = pf.name.len().saturating_mul(2);
                        let name_max_bytes = name_bytes.saturating_add(2);
                        let entry_size = (hdr_size + name_max_bytes).next_multiple_of(8);
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "entry_size is bounded by checked total_needed <= u32::MAX"
                        )]
                        let next_off = if idx + 1 < files.len() {
                            entry_size as u32
                        } else {
                            0
                        };
                        let e = &mut staged[offset..offset + hdr_size];
                        put_u32(
                            e,
                            offset_of!(SYSTEM_PAGEFILE_INFORMATION, NextEntryOffset),
                            next_off,
                        );
                        put_u32(
                            e,
                            offset_of!(SYSTEM_PAGEFILE_INFORMATION, TotalSize),
                            pf.total_pages,
                        );
                        put_u32(
                            e,
                            offset_of!(SYSTEM_PAGEFILE_INFORMATION, TotalInUse),
                            pf.used_pages,
                        );
                        put_u32(
                            e,
                            offset_of!(SYSTEM_PAGEFILE_INFORMATION, PeakUsage),
                            pf.peak_used_pages,
                        );
                        let name_off = offset + hdr_size;
                        if !pf.name.is_empty() {
                            let raw_name = nk_pod::as_bytes_slice(&pf.name);
                            staged[name_off..name_off + raw_name.len()].copy_from_slice(raw_name);
                        }
                        put_u16(&mut staged, name_off + name_bytes, 0);
                        let us_off = offset + offset_of!(SYSTEM_PAGEFILE_INFORMATION, PageFileName);
                        put_u16(
                            &mut staged,
                            us_off + offset_of!(UNICODE_STRING, Length),
                            u16::try_from(name_bytes).unwrap_or(u16::MAX),
                        );
                        put_u16(
                            &mut staged,
                            us_off + offset_of!(UNICODE_STRING, MaximumLength),
                            u16::try_from(name_max_bytes).unwrap_or(u16::MAX),
                        );
                        put_usize(
                            &mut staged,
                            us_off + offset_of!(UNICODE_STRING, Buffer),
                            buffer_orig_addr.wrapping_add(name_off),
                        );
                        offset += entry_size;
                    }
                    (STATUS_SUCCESS, needed_u32)
                }
            }
        }
        // `SystemMemoryListInformation` (80): 176-byte page-list counts.
        80 => fixed(&mut staged, Fixed::Exactly(176), &|out| {
            let free = crate::memory::free_frame_count();
            out[..176].fill(0);
            put_u64(out, 8, free); // FreePageCount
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
        157 => fixed(&mut staged, Fixed::AtLeast(8), &|out| {
            out.fill(0);
        }),
        // `SystemMemoryPartitionInformation` / boot partition info (184): 24 bytes zero.
        184 => fixed(&mut staged, Fixed::Exactly(24), &|out| {
            out[..24].fill(0);
        }),
        // `SystemCrashDumpStateInformation` (34): crash dump disabled.
        34 => fixed(&mut staged, Fixed::AtLeast(1), &|out| {
            out.fill(0);
        }),
        // `SystemObjectSecurityMode` (70): 4-byte `SeObjectSecurityMode` (0 = default).
        70 => fixed(&mut staged, Fixed::Exactly(4), &|out| {
            out[..4].fill(0);
        }),
        // `SystemProcessIdInformation` (88): look up a process's NT image path by PID.
        88 => {
            if length != 24 {
                (STATUS_INFO_LENGTH_MISMATCH, 24)
            } else {
                let pid = usize::from_le_bytes(staged[0..8].try_into().unwrap_or([0; 8]));
                let max_len = u16::from_le_bytes([staged[10], staged[11]]);
                let dst_addr = usize::from_le_bytes(staged[16..24].try_into().unwrap_or([0; 8]));
                match crate::process::cid::lookup_process(pid as u64) {
                    Err(st) => (st, 0),
                    Ok(proc_ref) => {
                        let units: Vec<u16> = if proc_ref.is_system() {
                            Vec::new()
                        } else if let Some(state) = proc_ref.user_state() {
                            state.image_path.clone()
                        } else {
                            Vec::new()
                        };
                        drop(proc_ref);
                        match u16::try_from(units.len().saturating_mul(2)) {
                            Err(_) => (STATUS_NAME_TOO_LONG, 0),
                            Ok(byte_len_u16) if max_len < byte_len_u16 => {
                                // Windows reports required length in `ImageName.MaximumLength`
                                // (offset +10) and zeroes `ImageName.Length` (offset +8).
                                put_u16(&mut staged, 8, 0);
                                put_u16(&mut staged, 10, byte_len_u16);
                                (STATUS_INFO_LENGTH_MISMATCH, 24)
                            }
                            Ok(byte_len_u16) if byte_len_u16 > 0 && dst_addr == 0 => {
                                (STATUS_INVALID_PARAMETER, 0)
                            }
                            Ok(byte_len_u16) => {
                                let byte_len = usize::from(byte_len_u16);
                                let copy_res = if byte_len > 0 {
                                    let bytes = nk_pod::as_bytes_slice(&units);
                                    let dst_buf = crate::syscall::capture::nested_va_ptr_mut(
                                        crate::syscall::capture::UserVa::from_usize(dst_addr),
                                    );
                                    // SAFETY: fault-protected copy to caller's `ImageName.Buffer`
                                    // (validated against `max_len >= byte_len` above).
                                    unsafe {
                                        crate::syscall::capture::UserOutBuf::new_result(
                                            dst_buf,
                                            Ok(byte_len),
                                            rq,
                                        )
                                    }
                                    .copy_from_slice(bytes)
                                } else {
                                    Ok(())
                                };
                                match copy_res {
                                    Ok(()) => {
                                        put_u16(&mut staged, 8, byte_len_u16);
                                        (STATUS_SUCCESS, 24)
                                    }
                                    Err(err) => (err, 0),
                                }
                            }
                        }
                    }
                }
            }
        }
        // `SystemBasicPerformanceInformation` (123): 24 bytes (`AvailablePages`,
        // `CommittedPages`, `CommitLimit`).
        123 => fixed(&mut staged, Fixed::Exactly(24), &|out| {
            let free = crate::memory::free_frame_count();
            put_u64(out, 0, free);
            put_u64(out, 8, 0);
            put_u64(out, 16, free.max(0x10000));
        }),
        // `SystemSecureBootInformation` (145): 2 bytes (`SecureBootEnabled`, `SecureBootCapable`).
        145 => fixed(&mut staged, Fixed::Exactly(2), &|out| {
            let (enabled, capable) = crate::security::ci::secure_boot_info();
            out[0] = enabled;
            out[1] = capable;
        }),
        // `SystemKernelDebuggerInformationEx` (149): 3 bytes (`Allowed = 0, Enabled = 0, Present = 0`).
        149 => fixed(&mut staged, Fixed::Exactly(3), &|out| {
            out[..3].fill(0);
        }),
        // `SystemLeapSecondInformation` (206): 8 bytes zero (`Enabled = 0, Flags = 0`).
        206 => fixed(&mut staged, Fixed::Exactly(8), &|out| {
            out[..8].fill(0);
        }),
        // `SystemFlags2Information` (207) & `SystemSecurityModelInformation` (208): 4 bytes zero.
        207 | 208 => fixed(&mut staged, Fixed::Exactly(4), &|out| {
            out[..4].fill(0);
        }),
        // `SystemMemoryUsageInformation` (182): 56 bytes (7 x `u64`:
        // `TotalPhysicalBytes`, `AvailableBytes`, `ResidentAvailableBytes`,
        // `CommittedBytes`, `SharedCommittedBytes`, `CommitLimitBytes`,
        // `PeakCommitmentBytes`).
        182 => fixed(&mut staged, Fixed::Exactly(56), &|out| {
            let (total_pages, _, _) = memory::physical_memory();
            let free_pages = crate::memory::free_frame_count();
            let total_bytes = total_pages.saturating_mul(memory::PAGE_SIZE as u64);
            let avail_bytes = free_pages.saturating_mul(memory::PAGE_SIZE as u64);
            let committed_bytes = total_bytes.saturating_sub(avail_bytes);
            put_u64(out, 0, total_bytes);
            put_u64(out, 8, avail_bytes);
            put_u64(out, 16, avail_bytes);
            put_u64(out, 24, committed_bytes);
            put_u64(out, 32, 0);
            put_u64(out, 40, total_bytes);
            put_u64(out, 48, committed_bytes);
        }),
        // `SystemBigPoolInformation`, `SystemSessionPoolTagInformation`, `SystemCoverageInformation`,
        // `SystemPlatformBinaryInformation`, `SystemMemoryTopologyInformation`,
        // `SystemSecureBootPolicyInformation`, `SystemBootMetadataInformation`,
        // `SystemVmGenerationCountInformation`, `SystemWriteConstraintInformation`: not present on NK.
        66 | 67 | 95 | 133 | 138 | 143 | 150 | 161 | 195 => (STATUS_NOT_SUPPORTED, 0),
        // `SystemHardwareSecurityTestInterfaceResultsInformation`: the HSTI
        // results the boot loader handed over. NK's hands over none, so, as
        // Windows' `SeQueryHSTIResults` answers then, none are found.
        166 => (STATUS_NOT_FOUND, 0),
        c if c >= MAX_SYSTEM_INFO_CLASS => {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
        }
        other if rq.is_user() => {
            if debug::trace_miss() {
                let pid = crate::process::process::current_pid();
                debug::print(format_args!(
                    "ex: NtQuerySystemInformation(class={other}, len={length}) unimplemented for user pid={pid}\n"
                ));
            }
            (STATUS_NOT_IMPLEMENTED, 0)
        }
        other => debug::bugcheck(format_args!(
            "NtQuerySystemInformation: NK does not implement information class {other}"
        )),
    };
    let write_len = if nt_success(status) {
        (reported as usize).min(staged.len())
    } else if class == 88 && status == STATUS_INFO_LENGTH_MISMATCH {
        // `SystemProcessIdInformation` writes `ImageName.Length`/`MaximumLength`
        // into the 24-byte input/output struct on `STATUS_INFO_LENGTH_MISMATCH`.
        24usize.min(staged.len())
    } else {
        0
    };
    if write_len > 0 {
        caller_out.copy_from_slice(&staged[..write_len])?;
    }
    return_length.write_opt(reported)?;
    NtSuccess::from_status(status)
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

#[cfg(feature = "selftest")]
/// The answers of a system with no driver verifier, started by
/// firmware; and which addresses are valid.
pub(crate) fn answers_test() -> Result<(), &'static str> {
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
    crate::syscall::self_test()?;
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
fn require_set_privilege(luid: u64, rq: &Requestor<'_>) -> Result<(), NTSTATUS> {
    if !rq.is_user() {
        return Ok(());
    }
    if !crate::security::access::has_privilege_id(luid, rq) {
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
pub(crate) fn set_system_information(
    rq: &Requestor<'_>,
    class: u32,
    information: UserInOutBuf<'_>,
    length: u32,
) -> NtResult {
    use nk_ntabi::sysinfo::{
        SYSTEM_ENTROPY_INTERRUPT_TIMING_INFORMATION_CLASS, SYSTEM_ENTROPY_TIMING_INFORMATION,
        SYSTEM_GDI_DRIVER_INFORMATION, SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS,
        SYSTEM_THREAD_CID_PRIORITY_INFORMATION,
    };

    if class == SYSTEM_ENTROPY_INTERRUPT_TIMING_INFORMATION_CLASS {
        let Some(ptr) = information.as_kernel_raw_mut() else {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        };
        if ptr.is_null() || length as usize != size_of::<SYSTEM_ENTROPY_TIMING_INFORMATION>() {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        // SAFETY: `as_kernel_raw_mut` guarantees `KernelMode`; exact structure length checked.
        let request = unsafe {
            ptr.cast::<SYSTEM_ENTROPY_TIMING_INFORMATION>()
                .read_unaligned()
        };
        // SAFETY: kernel-mode caller contract, the driver's routines.
        return NtSuccess::from_status(unsafe {
            crate::kcore::entropy::register(
                request.EntropyRoutine.addr(),
                request.InitializationRoutine.addr(),
                request.InitializationContext.addr(),
            )
        });
    }
    // `SystemExtendServiceTableInformation` (38 / `0x26`): `smss.exe` loads
    // `\SystemRoot\System32\win32k.sys` (and initializes it per session).
    if class == 38 {
        require_set_privilege(nk_security::token::SE_LOAD_DRIVER_PRIVILEGE, rq)?;
        if information.is_null() || length as usize != size_of::<nk_ntabi::io::UNICODE_STRING>() {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let wide = information.capture_unicode_string()?;
        if wide.is_empty() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let path = crate::rt::try_utf16_lossy(&wide)?;
        return NtSuccess::from_status(crate::io::driver::load_or_reinit_extended_service(&path));
    }
    // `SystemCrashDumpStateInformation` (34): `smss.exe` reports paging-file
    // crash-dump readiness; NK does not write crash dumps.
    if class == 34 {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED));
    }
    // `SystemLoadGdiDriverInformation` (26 / `0x1A`) and
    // `SystemLoadGdiDriverInSystemSpace` (54 / `0x36`): kernel-only GDI / Win32k
    // helper image loader (`hidparse.sys`, `cdd.dll`, etc.); writes raw kernel
    // image pointers back into `SYSTEM_GDI_DRIVER_INFORMATION`.
    if class == 26 || class == 54 {
        let Some(ptr) = information.as_kernel_raw_mut() else {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        };
        if ptr.is_null() || length as usize != size_of::<SYSTEM_GDI_DRIVER_INFORMATION>() {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let info_ptr = ptr.cast::<SYSTEM_GDI_DRIVER_INFORMATION>();
        // Class 26 (`SystemLoadGdiDriverInformation`) loads into session space;
        // class 54 (`SystemLoadGdiDriverInSystemSpace`) loads into system space.
        let load_flags = if class == 26 { 1 } else { 0 };
        // SAFETY: `info_ptr` is a valid kernel `SYSTEM_GDI_DRIVER_INFORMATION`
        // accessed strictly via raw pointers.
        let driver_name_ptr = unsafe { &raw const (*info_ptr).DriverName };
        // SAFETY: `driver_name_ptr` points to a valid kernel `UNICODE_STRING`.
        let driver_wide = unsafe { crate::rtl::copy_unicode(driver_name_ptr) };
        let (st, section, base) =
            crate::memory::load_system_image(&driver_wide, None, load_flags, true);
        if !base.is_null() && (nt_success(st) || st == STATUS_IMAGE_ALREADY_LOADED) {
            let base_addr = base.addr() as u64;
            let meta = crate::loader::with_module_view(base_addr, |module, image| {
                if module.base != base_addr {
                    return None;
                }
                let entry_va = nk_pe::image_headers(image)
                    .ok()
                    .filter(|h| h.entry_rva != 0)
                    .map(|h| module.base + u64::from(h.entry_rva));
                let export_va = (module.exports.rva != 0 && module.exports.size != 0)
                    .then_some(module.base + u64::from(module.exports.rva));
                Some((
                    entry_va,
                    export_va,
                    u32::try_from(module.size).unwrap_or(u32::MAX),
                ))
            })
            .flatten();
            let img_slot = info_ptr
                .wrapping_byte_add(core::mem::offset_of!(
                    SYSTEM_GDI_DRIVER_INFORMATION,
                    ImageAddress
                ))
                .cast::<*mut c_void>();
            // SAFETY: `info_ptr` is a writable kernel `SYSTEM_GDI_DRIVER_INFORMATION`.
            unsafe { img_slot.write_unaligned(base) };
            let sec_slot = info_ptr
                .wrapping_byte_add(core::mem::offset_of!(
                    SYSTEM_GDI_DRIVER_INFORMATION,
                    SectionPointer
                ))
                .cast::<*mut c_void>();
            // SAFETY: `info_ptr` is a writable kernel `SYSTEM_GDI_DRIVER_INFORMATION`.
            unsafe { sec_slot.write_unaligned(section) };
            if let Some((entry_va, export_va, img_len)) = meta {
                if let Some(ev) = entry_va {
                    let ep_slot = info_ptr
                        .wrapping_byte_add(core::mem::offset_of!(
                            SYSTEM_GDI_DRIVER_INFORMATION,
                            EntryPoint
                        ))
                        .cast::<*mut c_void>();
                    // SAFETY: `info_ptr` is a writable kernel `SYSTEM_GDI_DRIVER_INFORMATION`.
                    unsafe {
                        ep_slot
                            .write_unaligned(base.wrapping_byte_add(u64_to_usize(ev - base_addr)));
                    }
                }
                if let Some(xv) = export_va {
                    let exp_slot = info_ptr
                        .wrapping_byte_add(core::mem::offset_of!(
                            SYSTEM_GDI_DRIVER_INFORMATION,
                            ExportSectionPointer
                        ))
                        .cast::<*mut c_void>();
                    // SAFETY: `info_ptr` is a writable kernel `SYSTEM_GDI_DRIVER_INFORMATION`.
                    unsafe {
                        exp_slot
                            .write_unaligned(base.wrapping_byte_add(u64_to_usize(xv - base_addr)));
                    }
                }
                let len_slot = info_ptr
                    .wrapping_byte_add(core::mem::offset_of!(
                        SYSTEM_GDI_DRIVER_INFORMATION,
                        ImageLength
                    ))
                    .cast::<u32>();
                // SAFETY: `info_ptr` is a writable kernel `SYSTEM_GDI_DRIVER_INFORMATION`.
                unsafe { len_slot.write_unaligned(img_len) };
            }
        }
        if crate::debug::trace_miss() {
            // SAFETY: `driver_name_ptr` is a valid kernel `UNICODE_STRING`.
            let units = unsafe { crate::rtl::copy_unicode(driver_name_ptr) };
            let name = crate::rt::try_utf16_lossy(&units).unwrap_or_default();
            let img_slot = info_ptr
                .wrapping_byte_add(core::mem::offset_of!(
                    SYSTEM_GDI_DRIVER_INFORMATION,
                    ImageAddress
                ))
                .cast::<*mut c_void>();
            // SAFETY: `info_ptr` is a readable kernel `SYSTEM_GDI_DRIVER_INFORMATION`.
            let img_addr = unsafe { img_slot.read_unaligned() };
            crate::debug::print(format_args!(
                "gdi-load: class={class} {name} -> {st:#x} base={img_addr:p}\n",
            ));
        }
        return NtSuccess::from_status(st);
    }
    // `SystemUnloadGdiDriverInformation` (27 / `0x1B`): kernel-only unload of
    // an image loaded via class 26 / 54.
    if class == 27 {
        if rq.is_user() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        if information.is_null() || length as usize != size_of::<*mut c_void>() {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let section = information.read::<*mut c_void>()?;
        if !section.is_null() {
            // SAFETY: `section` came from `load_system_image` via class 26 / 54.
            let image =
                unsafe { alloc::boxed::Box::from_raw(section.cast::<crate::loader::Image>()) };
            // SAFETY: caller contract guarantees no code or pointers into the image remain live.
            unsafe { crate::loader::unload(*image) };
        }
        return Ok(NtSuccess::SUCCESS);
    }
    // `SystemThreadPriorityClientIdInformation` (82 / `0x52`): set a thread's
    // base priority by `CLIENT_ID` (used by `win32kbase`/`win32kfull` and
    // privileged services).
    if class == 82 {
        require_set_privilege(nk_security::token::SE_INC_BASE_PRIORITY_PRIVILEGE, rq)?;
        if information.is_null()
            || length as usize != size_of::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>()
        {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let req = information.read::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>()?;
        let Ok(priority) = u8::try_from(req.Priority) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        };
        if !(1..=31).contains(&priority) {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let held = crate::process::cid::lookup_thread(req.ClientId.UniqueThread.as_u64())?;
        if !req.ClientId.UniqueProcess.is_null() {
            let owner_pid = crate::process::process::thread_pid(&held);
            if owner_pid != req.ClientId.UniqueProcess.as_usize() {
                return Err(nk_ntabi::nt_err!(nk_ntabi::status::STATUS_INVALID_CID));
            }
        }
        held.set_priority(priority);
        return Ok(NtSuccess::SUCCESS);
    }
    // `SystemConsoleInformation` (132 / `0x84`): `kernelbase!ConsoleAllocate`
    // requests that `ConDrv` be demand-started via SCM (`io::service::start`),
    // falling back to the standard driver path only when a minimal test hive
    // omits a `Services\ConDrv` key. Require `SeTcbPrivilege` or
    // `SeLoadDriverPrivilege` in `UserMode`.
    if class == 132 {
        if rq.is_user()
            && require_set_privilege(nk_security::token::SE_TCB_PRIVILEGE, rq).is_err()
            && require_set_privilege(nk_security::token::SE_LOAD_DRIVER_PRIVILEGE, rq).is_err()
        {
            return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
        }
        return NtSuccess::from_status(match crate::io::service::start("ConDrv") {
            Ok(_) | Err(crate::io::service::ServiceError::Running) => STATUS_SUCCESS,
            Err(crate::io::service::ServiceError::NoKey) => crate::io::driver::load_demand_service(
                "ConDrv",
                "\\SystemRoot\\System32\\drivers\\condrv.sys",
                rq,
            ),
            Err(e) => e.status(),
        });
    }
    // `SystemPrioritySeperation` (39 / `0x27`): `winsrvext.dll` sets the
    // foreground quantum boost separation.
    if class == 39 {
        require_set_privilege(nk_security::token::SE_TCB_PRIVILEGE, rq)?;
        if information.is_null() || length != 4 {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let _ = information.read::<u32>()?;
        return Ok(NtSuccess::SUCCESS);
    }
    // `SystemSessionCreate` (47 / `0x2F`): `smss.exe` creates a new session,
    // attaches itself to it, and receives the assigned `SessionId`.
    if class == 47 {
        require_set_privilege(nk_security::token::SE_TCB_PRIVILEGE, rq)?;
        if information.is_null() || length != 4 {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let sid = crate::process::session::alloc_session_id();
        let proc_ref = crate::process::process::CurrentProcess::get()
            .ok_or(STATUS_INVALID_HANDLE)?
            .reference();
        let assign_st = crate::process::session::set_process_session(&proc_ref, sid);
        if !nk_ntabi::status::nt_success(assign_st) {
            return Err(assign_st.into());
        }
        information.into_out().write::<u32>(sid)?;
        return Ok(NtSuccess::SUCCESS);
    }
    // `SystemSessionDetach` (48 / `0x30`): `smss.exe` detaches from a session
    // after starting its initial processes, releasing its `process_refs` pin.
    if class == 48 {
        require_set_privilege(nk_security::token::SE_TCB_PRIVILEGE, rq)?;
        if let Some(cp) = crate::process::process::CurrentProcess::get() {
            let proc_ref = cp.reference();
            crate::process::session::detach_process_session(&proc_ref);
        }
        return Ok(NtSuccess::SUCCESS);
    }
    // `SystemWin32WerStartCallout` (177 / `0xB1`): error reporting starts for
    // the caller (no buffer) or, for a caller holding the TCB privilege, for
    // the process whose handle the 8-byte buffer holds.
    if class == 177 {
        return match length {
            0 => {
                let process = crate::process::process::CurrentProcess::get()
                    .ok_or(STATUS_INVALID_HANDLE)?
                    .reference();
                NtSuccess::from_status(crate::process::win32::wer_start(&process))
            }
            8 => {
                require_set_privilege(nk_security::token::SE_TCB_PRIVILEGE, rq)?;
                let handle = information.read::<nk_ntabi::ob::Handle>()?;
                let process = crate::object::handle::lookup_any::<
                    crate::process::process::Process,
                    crate::process::process::ProcessQueryAny,
                >(handle, rq)?;
                NtSuccess::from_status(crate::process::win32::wer_start(&process))
            }
            _ => Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH)),
        };
    }
    // `SystemPrefetcherInformation` (56 / `0x38`) and
    // `SystemSuperfetchInformation` (79 / `0x4F`): NK has no prefetcher and
    // no Superfetch, so there is nothing to set. `rdyboost.sys` sets the
    // prefetcher's boot phase from a worker when its boot plan times out,
    // and does not read the answer.
    if class == 56 || class == 79 {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED));
    }
    if class == SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS {
        let Some(ptr) = information.as_kernel_raw_mut() else {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        };
        // SAFETY: `as_kernel_raw_mut` guarantees `KernelMode`.
        return NtSuccess::from_status(unsafe {
            super::firmware::register_provider(ptr.cast(), length)
        });
    }
    if rq.is_user() {
        if crate::debug::trace_miss() {
            crate::debug::print(format_args!(
                "ex: NtSetSystemInformation(class={class}) unimplemented for user\n"
            ));
        }
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    crate::debug::bugcheck(format_args!(
        "ZwSetSystemInformation: NK does not implement information class {class}"
    ));
}
