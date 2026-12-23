//! WDK driver DDI exports extracted from `kernel/process/create.rs`.

#![allow(non_snake_case)]

use super::super::create::*;
use crate::syscall::capture;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;
use nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS;

/// `PsCaptureUserProcessParameters` (exported by `ntoskrnl.exe` as ordinal `#1`;
/// imported by `condrv.sys`): capture and normalize a caller-supplied
/// `RTL_USER_PROCESS_PARAMETERS` block into a single contiguous kernel pool
/// allocation that the caller frees with `ExFreePoolWithTag(ptr, 0)`.
///
/// # Safety
/// `out_params` must be a writable kernel pointer; `in_params` must point to a
/// readable `RTL_USER_PROCESS_PARAMETERS` in either user or kernel space.
pub(crate) unsafe extern "C" fn PsCaptureUserProcessParameters(
    out_params: *mut *mut c_void,
    in_params: *const c_void,
) -> NTSTATUS {
    if out_params.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe { out_params.write(core::ptr::null_mut()) };
    if in_params.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Use the calling thread's real `PreviousMode` rather than inferring mode
    // from the pointer's address half so a UserMode request cannot read kernel
    // memory by passing a kernel address.
    let mode = capture::PreviousMode::current();
    // SAFETY: `in_params` is validated against the thread's real `PreviousMode`.
    let (orig, cap) =
        match unsafe { capture::ddi::capture_process_params(in_params, mode, 1024 * 1024) } {
            Ok(pair) => pair,
            Err(st) => return st.as_raw(),
        };

    let header_size = size_of::<RTL_USER_PROCESS_PARAMETERS>().next_multiple_of(8);
    let str_bytes = |s: &[u16]| -> usize {
        if s.is_empty() {
            0
        } else {
            (s.len() * 2).next_multiple_of(8)
        }
    };
    let env_bytes = if cap.environment.is_empty() {
        0
    } else {
        (cap.environment.len() * 2).next_multiple_of(8)
    };
    let Some(total) = header_size
        .checked_add(str_bytes(&cap.current_dir))
        .and_then(|n| n.checked_add(str_bytes(&cap.dll_path)))
        .and_then(|n| n.checked_add(str_bytes(&cap.image_path)))
        .and_then(|n| n.checked_add(str_bytes(&cap.command_line)))
        .and_then(|n| n.checked_add(str_bytes(&cap.window_title)))
        .and_then(|n| n.checked_add(str_bytes(&cap.desktop_info)))
        .and_then(|n| n.checked_add(str_bytes(&cap.shell_info)))
        .and_then(|n| n.checked_add(str_bytes(&cap.runtime_data)))
        .and_then(|n| n.checked_add(env_bytes))
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    if total > 512 * 1024 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    let Ok(mut block_owner) =
        crate::memory::pool::PoolBlock::try_alloc_zeroed(total, u32::from_le_bytes(*b"PsPp"))
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let block = block_owner.as_mut_ptr();
    let pp_raw = block.cast::<RTL_USER_PROCESS_PARAMETERS>();
    // SAFETY: `block` is aligned and at least `size_of::<RTL_USER_PROCESS_PARAMETERS>()` bytes.
    unsafe { pp_raw.write(orig) };
    // SAFETY: `pp_raw` was just initialized above and is exclusively owned here.
    let pp = unsafe { &mut *pp_raw };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "total <= 512 KiB verified above"
    )]
    let total_u32 = total as u32;
    pp.MaximumLength = total_u32;
    pp.Length = total_u32;
    pp.Flags = orig.Flags | RTL_USER_PROC_PARAMS_NORMALIZED;

    let mut cursor = header_size;
    let mut pack_str = |s: &[u16]| -> UNICODE_STRING {
        if s.is_empty() {
            return UNICODE_STRING {
                Length: 0,
                MaximumLength: 0,
                Buffer: core::ptr::null_mut(),
            };
        }
        let dst = block.wrapping_add(cursor).cast::<u16>();
        // SAFETY: `total` reserved space for every captured string at 8-byte alignment.
        unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), dst, s.len()) };
        cursor += (s.len() * 2).next_multiple_of(8);
        let char_len = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        UNICODE_STRING {
            Length: u16::try_from(char_len * 2).unwrap_or(0xFFFE),
            MaximumLength: u16::try_from(s.len() * 2).unwrap_or(0xFFFE),
            Buffer: dst,
        }
    };

    pp.CurrentDirectory.DosPath = pack_str(&cap.current_dir);
    pp.DllPath = pack_str(&cap.dll_path);
    pp.ImagePathName = pack_str(&cap.image_path);
    pp.CommandLine = pack_str(&cap.command_line);
    pp.WindowTitle = pack_str(&cap.window_title);
    pp.DesktopInfo = pack_str(&cap.desktop_info);
    pp.ShellInfo = pack_str(&cap.shell_info);
    pp.RuntimeData = pack_str(&cap.runtime_data);
    pp.RedirectionDllName = UNICODE_STRING {
        Length: 0,
        MaximumLength: 0,
        Buffer: core::ptr::null_mut(),
    };
    pp.HeapPartitionName = UNICODE_STRING {
        Length: 0,
        MaximumLength: 0,
        Buffer: core::ptr::null_mut(),
    };

    if !cap.environment.is_empty() {
        let dst = block.wrapping_add(cursor).cast::<u16>();
        // SAFETY: `total` reserved `cap.environment.len() * 2` bytes starting at `cursor`.
        unsafe {
            core::ptr::copy_nonoverlapping(cap.environment.as_ptr(), dst, cap.environment.len());
        }
        pp.Environment = dst.cast();
        pp.EnvironmentSize = cap.environment.len() * 2;
    } else {
        pp.Environment = core::ptr::null_mut();
        pp.EnvironmentSize = 0;
    }
    // SAFETY: caller guarantees `out_params` is a valid writable pointer.
    unsafe { out_params.write(block_owner.into_raw().cast()) };
    STATUS_SUCCESS
}
