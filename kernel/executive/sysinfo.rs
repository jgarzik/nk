//! Questions a driver asks about the system it runs on: the classes of
//! `ZwQuerySystemInformation` that the binaries NK runs ask for, the
//! list of loaded modules, the version, whether the verifier watches a
//! driver, and whether a live dump can be taken.
//!
//! The length rules are `crate::lib::executive::sysinfo`.
//! `query_system_information` builds its answer into a kernel staging slice and
//! copies back through `UserInOutBuf` (only `RtlQueryModuleInformation` writes
//! directly into the caller's kernel buffer); nothing is written that Windows
//! does not write.

#![allow(non_snake_case)]

pub(super) use crate::kcore::{smp, time};
use crate::lib::executive::sysinfo::{self as rules, Fixed, Origin};
pub(super) use crate::memory::{LOWEST_USER_ADDRESS, USER_PROBE_ADDRESS};
pub(super) use crate::syscall::capture::Requestor;
pub(super) use crate::{debug, loader, memory};
use alloc::vec::Vec;
pub(super) use core::ffi::c_void;
pub(super) use core::mem::offset_of;
pub(super) use nk_ntabi::io::UNICODE_STRING;
pub(super) use nk_ntabi::status::*;
pub(super) use nk_ntabi::sysinfo::*;

/// One loaded image as the two module lists report it.
pub(super) struct Listed {
    pub(super) base: u64,
    pub(super) size: u32,
    /// How many hold it loaded: its importers for a library, else one.
    load_count: u16,
    pub(super) path: [u8; MODULE_PATH_LENGTH],
    pub(super) file_name: u16,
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
pub(super) fn listed() -> Option<Vec<Listed>> {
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
    struct ThreadSnap {
        tid: u64,
        create_time: i64,
        kernel_time: i64,
        user_time: i64,
        priority: i32,
        base_priority: i32,
        state: u32,
    }
    struct ProcSnap {
        pid: u64,
        parent_pid: u64,
        session_id: u32,
        base_priority: i32,
        create_time: i64,
        kernel_time: i64,
        user_time: i64,
        cycle_time: u64,
        name: Vec<u16>,
        threads: Vec<ThreadSnap>,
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
            base_priority: i32::from(p.base_priority() as i8),
            create_time: p.create_time(),
            kernel_time: p.kernel_time(),
            user_time: p.user_time(),
            cycle_time: p.cycle_time(),
            name,
            threads: Vec::new(),
        });
    }
    entries.sort_unstable_by_key(|e| e.pid);

    for t in &threads {
        let cid = t.cid();
        if let Ok(idx) = entries.binary_search_by_key(&cid[0], |e| e.pid)
            && crate::rt::try_push(
                &mut entries[idx].threads,
                ThreadSnap {
                    tid: cid[1],
                    create_time: t.create_time(),
                    kernel_time: t.kernel_time(),
                    user_time: t.user_time(),
                    priority: i32::from(t.priority() as i8),
                    base_priority: i32::from(t.base_priority() as i8),
                    state: u32::from(t.state()),
                },
            )
            .is_err()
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
        put_u64(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, CycleTime),
            e.cycle_time,
        );
        put_i64(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, CreateTime),
            e.create_time,
        );
        put_i64(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, UserTime),
            e.user_time,
        );
        put_i64(
            p,
            offset_of!(SYSTEM_PROCESS_INFORMATION, KernelTime),
            e.kernel_time,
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
        for (ti, ts) in e.threads.iter().enumerate() {
            let t = &mut out[threads_base + ti * thread_sz..threads_base + (ti + 1) * thread_sz];
            put_i64(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, KernelTime),
                ts.kernel_time,
            );
            put_i64(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, UserTime),
                ts.user_time,
            );
            put_i64(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, CreateTime),
                ts.create_time,
            );
            put_u64(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, UniqueProcess),
                e.pid,
            );
            put_u64(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, UniqueThread),
                ts.tid,
            );
            put_i32(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, Priority),
                ts.priority,
            );
            put_i32(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, BasePriority),
                ts.base_priority,
            );
            put_u32(
                t,
                offset_of!(SYSTEM_THREAD_INFORMATION, ThreadState),
                ts.state,
            );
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
pub(super) fn modules(out: &mut [u8]) -> Option<(NTSTATUS, u32, usize)> {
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
/// Core dispatch of `NtQuerySystemInformation` operating on a staged kernel
/// buffer. Returns `Ok((status, reported_length, write_len))` or early error
/// `Err(status)` when neither buffer nor `return_length` should be written.
pub(super) fn query_system_information_core(
    rq: &Requestor<'_>,
    class: u32,
    length: u32,
    buffer_orig_addr: usize,
    staged: &mut [u8],
    pid_req: Option<(usize, u16, bool)>,
    write_pid_image: impl FnOnce(&[u8]) -> Result<(), NtError>,
) -> Result<(NTSTATUS, Option<u32>, usize), NtError> {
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
            staged,
            Fixed::Exactly(const { size_u32(size_of::<SYSTEM_BASIC_INFORMATION>()) }),
            &basic,
        ),
        // Windows 10 19045.2006 accepts any buffer of at least one ULONG.
        SYSTEM_RECOMMENDED_SHARED_DATA_ALIGNMENT_CLASS => {
            fixed(staged, Fixed::AtLeast(4), &|out| {
                put_u32(out, 0, super::rundown::CACHE_LINE);
            })
        }
        SYSTEM_KERNEL_DEBUGGER_INFORMATION_CLASS => fixed(
            staged,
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
            staged,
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
                put_u32(staged, 0, 8);
                put_u32(staged, 4, crate::security::ci::code_integrity_options());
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
            if let Err(st) =
                require_set_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE, rq)
            {
                (st.as_raw(), 0)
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
        SYSTEM_POOL_ZEROING_INFORMATION_CLASS => fixed(staged, Fixed::Exactly(1), &|out| {
            // NK's pool supports zeroing (`ExAllocatePool2` / `alloc_zeroed`).
            out[0] = 1;
        }),
        SYSTEM_FIRMWARE_TABLE_INFORMATION_CLASS => {
            let (status, reported) = super::firmware::query_table(staged);
            let write_len = if nt_success(status) {
                reported.map_or(staged.len(), |r| (r as usize).min(staged.len()))
            } else if status == STATUS_BUFFER_TOO_SMALL {
                16usize.min(staged.len())
            } else {
                0
            };
            return Ok((status, reported, write_len));
        }
        SYSTEM_BOOT_ENTROPY_INFORMATION_CLASS => {
            if rq.is_user() {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            let size = const { size_u32(SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE) };
            if let Ok(exact) =
                <&mut [u8; SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE]>::try_from(&mut *staged)
            {
                (super::entropy::query(Some(exact)), size)
            } else {
                (STATUS_INFO_LENGTH_MISMATCH, size)
            }
        }
        SYSTEM_MODULE_INFORMATION_CLASS => match modules(staged) {
            Some((status, reported, written)) => {
                let copy_len = written.min(staged.len());
                return Ok((status, Some(reported), copy_len));
            }
            None => return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)),
        },
        SYSTEM_MODULE_INFORMATION_EX_CLASS => match modules_ex(staged, length) {
            Some(answer) => answer,
            None => return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)),
        },
        // `SystemProcessorInformation` (1) & `SystemEmulationProcessorInformation` (63): 12 bytes.
        1 | 63 => fixed(staged, Fixed::AtLeast(12), &|out| {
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
                put_u32(staged, 0, u32::from(highest));
                for node in 0..=highest {
                    let off = 8 + usize::from(node) * 8;
                    if staged.len() >= off + 8 {
                        put_u64(staged, off, smp::online_group(node));
                    }
                }
                (STATUS_SUCCESS, length.min(needed))
            }
        }
        // `SystemHypervisorSharedPageInformation` (197): no hypervisor shared page.
        197 => (STATUS_NOT_IMPLEMENTED, 0),
        // `SystemFeatureConfiguration*` (210, 211): feature staging not present.
        210 | 211 => (STATUS_NOT_IMPLEMENTED, 0),
        // `SystemPerformanceInformation` (2).
        2 => fixed(
            staged,
            Fixed::Grown {
                least: 0x138,
                whole: 0x158,
            },
            &|out| {
                let free = u32::try_from(crate::memory::free_frame_count()).unwrap_or(u32::MAX);
                out.fill(0);
                put_u32(out, 0x2C, free); // AvailablePages
                put_u32(out, 0x34, free.max(0x10000)); // CommitLimit
            },
        ),
        // `SystemTimeOfDayInformation` (3): as many of its 48 bytes as asked
        // for, and no more.
        3 if length > 48 => (STATUS_INFO_LENGTH_MISMATCH, 48),
        3 => {
            let n = length;
            let now = time::system_time();
            let boot = now.saturating_sub(time::interrupt_time());
            let mut raw = [0u8; 48];
            raw[0..8].copy_from_slice(&boot.to_le_bytes());
            raw[8..16].copy_from_slice(&now.to_le_bytes());
            raw[16..24].copy_from_slice(&super::timezone::bias().to_le_bytes());
            staged[..n as usize].copy_from_slice(&raw[..n as usize]);
            (STATUS_SUCCESS, n)
        }
        // `SystemRangeStartInformation` (50): 8-byte canonical system start.
        50 => fixed(staged, Fixed::Exactly(8), &|out| {
            put_u64(out, 0, crate::lib::bootinfo::HHDM_BASE);
        }),
        // `SystemFlushInformation` (192): 32 bytes (`ProcessorCacheFlushSize = 64`).
        192 => fixed(staged, Fixed::AtLeast(32), &|out| {
            out[..32].fill(0);
            put_u32(out, 4, 64);
        }),
        // `SystemKernelVaShadowInformation` (196): 4 bytes zero.
        196 => fixed(staged, Fixed::AtLeast(4), &|out| {
            out[..4].fill(0);
        }),
        // `SystemSpeculationControlInformation` (201): 8 bytes zero.
        201 => fixed(staged, Fixed::Grown { least: 4, whole: 8 }, &|out| {
            out.fill(0);
        }),
        // `SystemTimeZoneInformation` (44): 172-byte `RTL_TIME_ZONE_INFORMATION`
        // populated from `CurrentControlSet\Control\TimeZoneInformation`.
        44 => fixed(staged, Fixed::AtLeast(172), &|out| {
            let mut raw = [0u8; 172];
            super::timezone::encode_static(&mut raw);
            out[..172].copy_from_slice(&raw);
        }),
        // `SystemSystemPartitionInformation` (98): inline `UNICODE_STRING` +
        // UTF-16LE NUL-terminated system/boot partition device path (measured
        // on Windows 10 19045.2006: `STATUS_BUFFER_TOO_SMALL` with required
        // byte length when buffer is too short).
        98 => match crate::process::sysdll::system_partition_device() {
            Some(path) => {
                match rules::encode_unicode_string_info(path, buffer_orig_addr as u64, staged) {
                    Ok(written) => (STATUS_SUCCESS, written),
                    Err(needed) if needed > 0 => (STATUS_BUFFER_TOO_SMALL, needed),
                    Err(_) => (STATUS_INSUFFICIENT_RESOURCES, 0),
                }
            }
            None => (STATUS_OBJECT_NAME_NOT_FOUND, 0),
        },
        // `SystemDynamicTimeZoneInformation` (102): 432-byte
        // `RTL_DYNAMIC_TIME_ZONE_INFORMATION` matching class 44 plus
        // `TimeZoneKeyName` and `DynamicDaylightTimeDisabled` (measured on
        // Windows 10 19045.2006: `< 432` -> `STATUS_INFO_LENGTH_MISMATCH`,
        // `ReturnLength = 432`).
        102 => fixed(staged, Fixed::AtLeast(432), &|out| {
            let mut raw = [0u8; 432];
            super::timezone::encode_dynamic(&mut raw);
            out[..432].copy_from_slice(&raw);
        }),
        // `SystemBootEnvironmentInformation` (90): 32 bytes, or the 20 it
        // first had (`FirmwareTypeUefi = 2`).
        90 if length < 20 => (STATUS_INFO_LENGTH_MISMATCH, 32),
        90 => fixed(
            staged,
            Fixed::AtLeast(if length < 32 { 20 } else { 32 }),
            &|out| {
                out.fill(0);
                put_u32(out, 16, 2); // FirmwareTypeUefi
            },
        ),
        // `SystemErrorPortTimeouts` (115): 8 bytes (`StartTimeout`, `CommTimeout`).
        115 => fixed(staged, Fixed::AtLeast(8), &|out| {
            out[..8].fill(0);
        }),
        // `SystemProcessorFeaturesInformation` (154): 32 bytes zero.
        154 => fixed(staged, Fixed::AtLeast(32), &|out| {
            out[..32].fill(0);
        }),
        // `SystemProcessInformation` (5): snapshot of all live processes and their threads.
        SYSTEM_PROCESS_INFORMATION_CLASS => process_list(staged, buffer_orig_addr, length),
        // `SystemFlagsInformation` (9): 4-byte `NtGlobalFlag` (0).
        9 => fixed(staged, Fixed::Exactly(4), &|out| {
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
                        put_u16(staged, name_off + name_bytes, 0);
                        let us_off = offset + offset_of!(SYSTEM_PAGEFILE_INFORMATION, PageFileName);
                        put_u16(
                            staged,
                            us_off + offset_of!(UNICODE_STRING, Length),
                            u16::try_from(name_bytes).unwrap_or(u16::MAX),
                        );
                        put_u16(
                            staged,
                            us_off + offset_of!(UNICODE_STRING, MaximumLength),
                            u16::try_from(name_max_bytes).unwrap_or(u16::MAX),
                        );
                        put_usize(
                            staged,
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
        80 => fixed(staged, Fixed::AtLeast(176), &|out| {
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
        // `SystemVhdBootInformation` (157): 24 bytes zero (`OsVhdBoot = FALSE`).
        157 => fixed(staged, Fixed::AtLeast(24), &|out| {
            out.fill(0);
        }),
        // `SystemMemoryPartitionInformation` / boot partition info (184): 24 bytes zero.
        184 => fixed(staged, Fixed::Exactly(24), &|out| {
            out[..24].fill(0);
        }),
        // `SystemObjectSecurityMode` (70): 4-byte `SeObjectSecurityMode` (0 = default).
        70 => fixed(staged, Fixed::Exactly(4), &|out| {
            out[..4].fill(0);
        }),
        // `SystemProcessIdInformation` (88): look up a process's NT image path by PID.
        88 => {
            if let Some((pid, max_len, dst_is_null)) = pid_req {
                match crate::process::cid::lookup_process(pid as u64) {
                    Err(st) => (st.as_raw(), 0),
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
                                put_u16(staged, 8, 0);
                                put_u16(staged, 10, byte_len_u16);
                                (STATUS_INFO_LENGTH_MISMATCH, 24)
                            }
                            Ok(byte_len_u16) if byte_len_u16 > 0 && dst_is_null => {
                                (STATUS_INVALID_PARAMETER, 0)
                            }
                            Ok(byte_len_u16) => {
                                let copy_res = if byte_len_u16 > 0 {
                                    let bytes = nk_pod::as_bytes_slice(&units);
                                    write_pid_image(bytes)
                                } else {
                                    Ok(())
                                };
                                match copy_res {
                                    Ok(()) => {
                                        put_u16(staged, 8, byte_len_u16);
                                        (STATUS_SUCCESS, 24)
                                    }
                                    Err(err) => (err.as_raw(), 0),
                                }
                            }
                        }
                    }
                }
            } else {
                (STATUS_INFO_LENGTH_MISMATCH, 24)
            }
        }
        // `SystemBasicPerformanceInformation` (123): 32 bytes (`AvailablePages`,
        // `CommittedPages`, `CommitLimit`, `PeakCommitment`).
        123 => fixed(staged, Fixed::Exactly(32), &|out| {
            let free = crate::memory::free_frame_count();
            put_u64(out, 0, free);
            put_u64(out, 8, 0);
            put_u64(out, 16, free.max(0x10000));
            put_u64(out, 24, 0);
        }),
        // `SystemSecureBootInformation` (145): 2 bytes (`SecureBootEnabled`, `SecureBootCapable`).
        145 => fixed(staged, Fixed::AtLeast(2), &|out| {
            let (enabled, capable) = crate::security::ci::secure_boot_info();
            out[0] = enabled;
            out[1] = capable;
        }),
        // `SystemKernelDebuggerInformationEx` (149): 3 bytes (`Allowed = 0, Enabled = 0, Present = 0`).
        149 => fixed(staged, Fixed::AtLeast(3), &|out| {
            out[..3].fill(0);
        }),
        // `SystemLeapSecondInformation` (206): 8 bytes zero (`Enabled = 0, Flags = 0`).
        206 => fixed(staged, Fixed::Exactly(8), &|out| {
            out[..8].fill(0);
        }),
        // `SystemFlags2Information` (207): 4 bytes zero.
        207 => fixed(staged, Fixed::Exactly(4), &|out| {
            out[..4].fill(0);
        }),
        // `SystemSecurityModelInformation` (208): 4 bytes zero, as many of
        // them as fit; a buffer too small for all is no error.
        208 => {
            staged.fill(0);
            (STATUS_SUCCESS, 4)
        }
        // `SystemMemoryUsageInformation` (182): 56 bytes (7 x `u64`:
        // `TotalPhysicalBytes`, `AvailableBytes`, `ResidentAvailableBytes`,
        // `CommittedBytes`, `SharedCommittedBytes`, `CommitLimitBytes`,
        // `PeakCommitmentBytes`).
        182 => fixed(staged, Fixed::Exactly(56), &|out| {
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
        // `SystemProcessorPerformanceInformation` (8): 48 bytes per active
        // processor in group 0 (`IdleTime`, `KernelTime`, `UserTime`,
        // `DpcTime`, `InterruptTime`, `InterruptCount`, `Spare0`).
        8 => {
            const ENTRY: usize = 48;
            let n = (smp::active_processor_count(0) as usize).max(1);
            let needed = n * ENTRY;
            // Windows 10 19045.2006 (`oracle/user/timer.txt`) requires a
            // non-zero multiple of 48 bytes; non-multiples (including 0, 47,
            // 49, and 4096) fail with `STATUS_INFO_LENGTH_MISMATCH` and report
            // `48 * active_cpus`.
            if staged.len() < ENTRY || !staged.len().is_multiple_of(ENTRY) {
                (
                    STATUS_INFO_LENGTH_MISMATCH,
                    u32::try_from(needed).unwrap_or(u32::MAX),
                )
            } else {
                let count = (staged.len() / ENTRY).min(n);
                let freq = time::frequency();
                for cpu in 0..count {
                    let off = cpu * ENTRY;
                    staged[off..off + ENTRY].fill(0);
                    let (idle_cyc, kern_cyc, user_cyc, ticks) =
                        crate::arch::percpu_of(cpu).map_or((0, 0, 0, 0), |p| {
                            (
                                p.idle_cycles(),
                                p.kernel_cycles(),
                                p.user_cycles(),
                                p.ticks(),
                            )
                        });
                    let idle_time = crate::lib::kcore::counter_to_time(idle_cyc, freq);
                    // Per Windows `SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION`,
                    // `KernelTime` includes `IdleTime`.
                    let kernel_time =
                        crate::lib::kcore::counter_to_time(kern_cyc.saturating_add(idle_cyc), freq);
                    let user_time = crate::lib::kcore::counter_to_time(user_cyc, freq);
                    put_u64(staged, off, idle_time);
                    put_u64(staged, off + 8, kernel_time);
                    put_u64(staged, off + 16, user_time);
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "InterruptCount is a wrapping 32-bit Windows counter"
                    )]
                    let irq_count = ticks as u32;
                    put_u32(staged, off + 40, irq_count);
                }
                (
                    STATUS_SUCCESS,
                    u32::try_from(count * ENTRY).unwrap_or(u32::MAX),
                )
            }
        }
        // `SystemTimeAdjustmentInformation` (28): 12 bytes (`TimeAdjustment`,
        // `TimeIncrement`, `Enable = 1` indicating fixed-tick increment with no
        // drift adjustment).
        // With 24 bytes, the precise form: Windows 10 19045.2006, its clock
        // not adjusted, gives 100,000,000 for both numbers.
        28 if length == 24 => fixed(staged, Fixed::Exactly(24), &|out| {
            const UNADJUSTED: u64 = 100_000_000;
            put_u64(out, 0, UNADJUSTED);
            put_u64(out, 8, UNADJUSTED);
            put_u64(out, 16, 1);
        }),
        28 => fixed(staged, Fixed::Exactly(12), &|out| {
            let inc = time::time_increment();
            out[..12].fill(0);
            put_u32(out, 0, inc);
            put_u32(out, 4, inc);
            out[8] = 1;
        }),
        // `SystemSoftRebootInformation` (151): 4-byte `ExSoftRebootFlags`
        // (NK never soft-reboots, matching `ExIsSoftBoot() == 0`). Windows
        // tells a program that holds `SeShutdownPrivilege` disabled.
        151 => fixed(staged, Fixed::AtLeast(4), &|out| {
            put_u32(out, 0, 0);
        }),
        SYSTEM_FILECACHE_INFORMATION_CLASS => {
            use nk_ntabi::sysinfo::SYSTEM_FILECACHE_INFORMATION as CacheInfo;
            fixed(
                staged,
                Fixed::AtLeast(const { size_u32(size_of::<CacheInfo>()) }),
                &|out| {
                    let s = crate::memory::cache::stats();
                    out[..size_of::<CacheInfo>()].fill(0);
                    let cur_bytes = (s.current_pages * crate::memory::PAGE_SIZE) as u64;
                    let peak_bytes = (s.peak_pages * crate::memory::PAGE_SIZE) as u64;
                    for (at, value) in [
                        (offset_of!(CacheInfo, CurrentSize), cur_bytes),
                        (offset_of!(CacheInfo, PeakSize), peak_bytes),
                        (offset_of!(CacheInfo, PageFaultCount), s.page_faults as u64),
                        // The limits Windows starts with; NK trims by need
                        // and has none of its own.
                        (offset_of!(CacheInfo, MinimumWorkingSet), 0x100),
                        (offset_of!(CacheInfo, MaximumWorkingSet), 0x100_0000),
                        (
                            offset_of!(CacheInfo, CurrentSizeIncludingTransitionInPages),
                            s.current_including_transition,
                        ),
                        (
                            offset_of!(CacheInfo, PeakSizeIncludingTransitionInPages),
                            s.peak_including_transition,
                        ),
                    ] {
                        put_u64(out, at, value);
                    }
                },
            )
        }
        // `SystemPolicyInformation` (134): `SYSTEM_POLICY_INFORMATION` (32 B).
        // Measured on Windows 10 19045.2006: any length != 32 fails with
        // `STATUS_INFO_LENGTH_MISMATCH` (`ReturnLength = 32`); a 32-byte header
        // with null/empty `InputData` fails with `STATUS_BUFFER_TOO_SMALL`
        // (`ReturnLength = 32`). Non-empty requests carry Warbird-encrypted
        // `ExHandleSPCall2` licensing payloads that a clean-room kernel cannot
        // decrypt, so they fail closed with `STATUS_NOT_IMPLEMENTED`.
        134 => {
            if length != 32 {
                (STATUS_INFO_LENGTH_MISMATCH, 32)
            } else {
                let in_addr = staged
                    .get(0..8)
                    .and_then(|b| <[u8; 8]>::try_from(b).ok())
                    .map_or(0, u64::from_le_bytes);
                let in_size = staged
                    .get(16..20)
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map_or(0, u32::from_le_bytes);
                if in_addr == 0 || in_size == 0 {
                    (STATUS_BUFFER_TOO_SMALL, 32)
                } else {
                    if debug::trace_miss() {
                        let pid = crate::process::process::current_pid();
                        debug::print(format_args!(
                            "ex: NtQuerySystemInformation(134) Warbird SPCall2 payload (in={in_size}) unsupported for pid={pid}\n"
                        ));
                    }
                    (STATUS_NOT_IMPLEMENTED, 0)
                }
            }
        }
        // Classes 113 and 185 answer the same whatever the buffer, 158 is one
        // byte and 221 one ULONG: measured on a 19045 machine with none of
        // the features they report.
        113 => (STATUS_QUOTA_NOT_ENABLED, 0),
        185 => (STATUS_INVALID_PARAMETER, 0),
        158 => fixed(staged, Fixed::AtLeast(1), &|out| out[0] = 1),
        221 => fixed(staged, Fixed::Exactly(4), &|out| put_u32(out, 0, 0)),
        // Set-only classes (`SystemRegisterFirmwareTableInformationHandler`,
        // `SystemErrorPortInformation`, `SystemSessionBigPoolInformation` /
        // class 93) and `SystemCrashDumpStateInformation` (34) have no
        // query handler on Windows.
        34 | 75 | 89 | 93 => {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
        }
        // `SystemPrefetcherInformation`, `SystemBigPoolInformation`,
        // `SystemSessionPoolTagInformation`, `SystemCoverageInformation`,
        // `SystemPagedPoolInformationEx`, `SystemPlatformBinaryInformation`,
        // `SystemMemoryTopologyInformation`, `SystemSecureBootPolicyInformation`,
        // `SystemBootMetadataInformation`, `SystemVmGenerationCountInformation`,
        // `SystemWriteConstraintInformation`: not present on NK.
        56 | 66 | 67 | 95 | 119 | 133 | 138 | 143 | 150 | 161 | 195 => (STATUS_NOT_SUPPORTED, 0),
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
        24usize.min(staged.len())
    } else {
        0
    };
    Ok((status, Some(reported), write_len))
}

#[cfg(feature = "selftest")]
/// The answers of a system with no driver verifier, started by
/// firmware; and which addresses are valid.
pub(crate) fn answers_test() -> Result<(), &'static str> {
    let mut flags = 7u32;
    // SAFETY: a local.
    let status = unsafe { super::exports::MmIsVerifierEnabled(&raw mut flags) };
    // SAFETY: null is allowed.
    let none = unsafe { super::exports::MmIsVerifierEnabled(core::ptr::null_mut()) };
    if (status, flags, none) != (STATUS_NOT_SUPPORTED, 0, STATUS_NOT_SUPPORTED)
        || super::exports::MmAddVerifierThunks(core::ptr::null_mut(), 0) != STATUS_NOT_SUPPORTED
    {
        return Err("the driver verifier is not reported as off");
    }
    if super::exports::ExIsSoftBoot() != 0 {
        return Err("ExIsSoftBoot says the firmware was skipped");
    }
    let here = (&raw const flags).cast::<c_void>();
    let code = answers_test as *const c_void;
    if super::exports::MmIsAddressValid(here) != 1 || super::exports::MmIsAddressValid(code) != 1 {
        return Err("MmIsAddressValid says the stack or the kernel's code is not mapped");
    }
    // Address zero, and the hole between the halves of the address
    // space, are never mapped.
    let hole = core::ptr::without_provenance::<c_void>(0x0000_8000_0000_0000);
    if super::exports::MmIsAddressValid(core::ptr::null()) != 0
        || super::exports::MmIsAddressValid(hole) != 0
    {
        return Err("MmIsAddressValid says an address nothing maps is valid");
    }
    // `SystemPolicyInformation` (134) ABI validation (Windows 10 19045.2006).
    let mut ret = 0u32;
    let mut small = [0u8; 16];
    // SAFETY: local buffers of stated sizes.
    let st_len = unsafe {
        crate::syscall::zw::ZwQuerySystemInformation(
            134,
            small.as_mut_ptr().cast(),
            16,
            &raw mut ret,
        )
    };
    if st_len != STATUS_INFO_LENGTH_MISMATCH || ret != 32 {
        return Err("SystemPolicyInformation(len=16) did not report INFO_LENGTH_MISMATCH/32");
    }
    let mut spi = [0u8; 32];
    ret = 0;
    // SAFETY: local 32-byte zeroed SYSTEM_POLICY_INFORMATION buffer.
    let st_empty = unsafe {
        crate::syscall::zw::ZwQuerySystemInformation(134, spi.as_mut_ptr().cast(), 32, &raw mut ret)
    };
    if st_empty != STATUS_BUFFER_TOO_SMALL || ret != 32 {
        return Err("SystemPolicyInformation(empty input) did not report BUFFER_TOO_SMALL/32");
    }
    // `SystemFileCacheInformation` (21) peak >= current invariant.
    let mut fc = [0u8; size_of::<nk_ntabi::sysinfo::SYSTEM_FILECACHE_INFORMATION>()];
    ret = 0;
    // SAFETY: local SYSTEM_FILECACHE_INFORMATION buffer.
    let st_fc = unsafe {
        crate::syscall::zw::ZwQuerySystemInformation(
            SYSTEM_FILECACHE_INFORMATION_CLASS,
            fc.as_mut_ptr().cast(),
            size_u32(fc.len()),
            &raw mut ret,
        )
    };
    let read_u64 = |off: usize| u64::from_le_bytes(fc[off..off + 8].try_into().unwrap_or([0; 8]));
    let cur = read_u64(offset_of!(
        nk_ntabi::sysinfo::SYSTEM_FILECACHE_INFORMATION,
        CurrentSize
    ));
    let peak = read_u64(offset_of!(
        nk_ntabi::sysinfo::SYSTEM_FILECACHE_INFORMATION,
        PeakSize
    ));
    let cur_all = read_u64(offset_of!(
        nk_ntabi::sysinfo::SYSTEM_FILECACHE_INFORMATION,
        CurrentSizeIncludingTransitionInPages
    ));
    let peak_all = read_u64(offset_of!(
        nk_ntabi::sysinfo::SYSTEM_FILECACHE_INFORMATION,
        PeakSizeIncludingTransitionInPages
    ));
    if st_fc != STATUS_SUCCESS || peak < cur || peak_all < cur_all {
        return Err("SystemFileCacheInformation peaks fell below current sizes");
    }
    crate::syscall::self_test()?;
    Ok(())
}

/// Require `privilege` when the caller is in `UserMode`.
fn require_set_privilege(luid: u64, rq: &Requestor<'_>) -> Result<(), NtError> {
    if !rq.is_user() {
        return Ok(());
    }
    if !crate::security::access::has_privilege_id(luid, rq) {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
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
/// Outputs populated into `SYSTEM_GDI_DRIVER_INFORMATION` by class 26 / 54.
pub(super) struct GdiDriverOutputs {
    pub(super) image_address: *mut c_void,
    pub(super) section_pointer: *mut c_void,
    pub(super) entry_point: Option<*mut c_void>,
    pub(super) export_section_pointer: Option<*mut c_void>,
    pub(super) image_length: Option<u32>,
}

/// Check caller privilege for `NtSetSystemInformation` classes.
pub(super) fn check_set_privilege(luid: u64, rq: &Requestor<'_>) -> Result<(), NtError> {
    require_set_privilege(luid, rq)
}

/// Core implementation of `SystemEntropyInterruptTimingInformation` (`0x83`).
pub(super) fn set_entropy_timing_core(
    rq: &Requestor<'_>,
    request: SYSTEM_ENTROPY_TIMING_INFORMATION,
) -> NtResult {
    if rq.is_user() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    // SAFETY: `rq` is `KernelMode`; kernel driver supplies valid callback routines.
    NtSuccess::from_status(unsafe {
        crate::kcore::entropy::register(
            request.EntropyRoutine.addr(),
            request.InitializationRoutine.addr(),
            request.InitializationContext.addr(),
        )
    })
}

/// Core implementation of `SystemExtendServiceTableInformation` (38).
pub(super) fn extend_service_table_core(wide: &[u16]) -> NtResult {
    if wide.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let path = crate::rt::try_utf16_lossy(wide)?;
    NtSuccess::from_status(crate::io::driver::load_or_reinit_extended_service(&path))
}

/// Core implementation of `SystemLoadGdiDriverInformation` (26) /
/// `SystemLoadGdiDriverInSystemSpace` (54).
pub(super) fn load_gdi_driver_core(
    rq: &Requestor<'_>,
    class: u32,
    driver_wide: &[u16],
) -> Result<(NTSTATUS, Option<GdiDriverOutputs>), NtError> {
    if rq.is_user() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    let load_flags = if class == 26 { 1 } else { 0 };
    let (st, section, base) = crate::memory::load_system_image(driver_wide, None, load_flags, true);
    let out =
        (!base.is_null() && (nt_success(st) || st == STATUS_IMAGE_ALREADY_LOADED)).then(|| {
            let base_addr = base.addr() as u64;
            let meta = crate::loader::with_module_view(base_addr, |module, image| {
                if module.base != base_addr {
                    return None;
                }
                let entry_va = crate::lib::pe::image_headers(image)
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
            GdiDriverOutputs {
                image_address: base,
                section_pointer: section,
                entry_point: meta
                    .and_then(|(ev, _, _)| ev)
                    .map(|ev| base.wrapping_byte_add(u64_to_usize(ev - base_addr))),
                export_section_pointer: meta
                    .and_then(|(_, xv, _)| xv)
                    .map(|xv| base.wrapping_byte_add(u64_to_usize(xv - base_addr))),
                image_length: meta.map(|(_, _, len)| len),
            }
        });
    if crate::debug::trace_miss() {
        let name = crate::rt::try_utf16_lossy(driver_wide).unwrap_or_default();
        let img_addr = out
            .as_ref()
            .map_or(core::ptr::null_mut(), |o| o.image_address);
        crate::debug::print(format_args!(
            "gdi-load: class={class} {name} -> {st:#x} base={img_addr:p}\n",
        ));
    }
    Ok((st, out))
}

/// Core implementation of `SystemUnloadGdiDriverInformation` (27).
pub(super) fn unload_gdi_driver_core(rq: &Requestor<'_>, section_addr: usize) -> NtResult {
    if rq.is_user() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    crate::memory::unload_system_image(section_addr);
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `SystemThreadPriorityClientIdInformation` (82).
pub(super) fn set_thread_priority_cid_core(
    req: SYSTEM_THREAD_CID_PRIORITY_INFORMATION,
) -> NtResult {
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
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `SystemConsoleInformation` (132).
pub(super) fn set_console_information_core(rq: &Requestor<'_>) -> NtResult {
    if rq.is_user()
        && require_set_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE, rq).is_err()
        && require_set_privilege(crate::lib::security::token::SE_LOAD_DRIVER_PRIVILEGE, rq).is_err()
    {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    NtSuccess::from_status(match crate::io::service::start("ConDrv") {
        Ok(_) | Err(crate::io::service::ServiceError::Running) => STATUS_SUCCESS,
        Err(crate::io::service::ServiceError::NoKey) => crate::io::driver::load_demand_service(
            "ConDrv",
            "\\SystemRoot\\System32\\drivers\\condrv.sys",
        ),
        Err(e) => e.status(),
    })
}

/// Core implementation of `SystemSessionCreate` (47).
pub(super) fn session_create_core() -> Result<u32, NtError> {
    let sid = crate::process::session::alloc_session_id();
    let proc_ref = crate::process::process::CurrentProcess::get()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?
        .reference();
    let assign_st = crate::process::session::set_process_session(&proc_ref, sid);
    nk_ntabi::status::NtSuccess::from_status(assign_st)?;
    Ok(sid)
}

/// Core implementation of `SystemSessionDetach` (48).
pub(super) fn session_detach_core(rq: &Requestor<'_>) -> NtResult {
    require_set_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE, rq)?;
    if let Some(cp) = crate::process::process::CurrentProcess::get() {
        let proc_ref = cp.reference();
        crate::process::session::detach_process_session(&proc_ref);
    }
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `SystemWin32WerStartCallout` (177).
pub(super) fn wer_start_core(
    rq: &Requestor<'_>,
    process_handle: Option<nk_ntabi::ob::Handle>,
) -> NtResult {
    match process_handle {
        None => {
            let process = crate::process::process::CurrentProcess::get()
                .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?
                .reference();
            NtSuccess::from_status(crate::process::win32::wer_start(&process))
        }
        Some(handle) => {
            let process = crate::object::handle::lookup_any::<
                crate::process::process::Process,
                crate::process::process::ProcessQueryAny,
            >(handle, rq)?;
            NtSuccess::from_status(crate::process::win32::wer_start(&process))
        }
    }
}

/// Core fallback for unhandled `NtSetSystemInformation` classes.
pub(super) fn set_system_information_unhandled(rq: &Requestor<'_>, class: u32) -> NtResult {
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
