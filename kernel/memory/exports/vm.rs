//! WDK driver DDI exports extracted from `kernel/memory/vm.rs`.

#![allow(non_snake_case)]

use super::super::vm::*;
use super::super::{PAGE_SIZE, phys_to_virt};
use crate::lib::memory::vad::USER_PROBE_VA;
use crate::process::process;
use core::ffi::c_void;
use nk_ntabi::status::*;

/// [`MmCopyVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/):
/// copy `buffer_size` bytes from `from_address` in `from_process` to
/// `to_address` in `to_process`, writing bytes copied into `return_size`.
///
/// # Safety
/// `from_process` and `to_process` are live `EPROCESS` pointers; `return_size`
/// is a valid writable kernel pointer (or null).
#[allow(non_snake_case, clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn MmCopyVirtualMemory(
    from_process: *mut process::Process,
    from_address: *const c_void,
    to_process: *mut process::Process,
    to_address: *mut c_void,
    buffer_size: usize,
    previous_mode: i8,
    return_size: *mut usize,
) -> NTSTATUS {
    if !return_size.is_null() {
        // SAFETY: per the contract.
        unsafe { return_size.write(0) };
    }
    if from_process.is_null() || to_process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if buffer_size == 0 {
        return STATUS_SUCCESS;
    }
    let cur_proc_id = process::active_address_space_id();
    let src_proc = from_process;
    let dst_proc = to_process;
    let src_va = from_address.addr() as u64;
    let dst_va = to_address.addr() as u64;

    if previous_mode != 0
        && (src_va
            .checked_add(buffer_size as u64)
            .is_none_or(|e| e > USER_PROBE_VA)
            || dst_va
                .checked_add(buffer_size as u64)
                .is_none_or(|e| e > USER_PROBE_VA))
    {
        return STATUS_ACCESS_VIOLATION;
    }

    // SAFETY: callers pass live referenced `Process` pointers (`SafeBody`).
    let src_space = unsafe { &*src_proc }.space();
    // SAFETY: as above.
    let dst_space = unsafe { &*dst_proc }.space();

    let mut copied = 0usize;
    let mut status = STATUS_SUCCESS;
    let mut rem = buffer_size;
    let mut cur_src = src_va;
    let mut cur_dst = dst_va;
    let src_is_current = src_proc.addr() == cur_proc_id;
    let dst_is_current = dst_proc.addr() == cur_proc_id;

    while rem > 0 {
        let src_off = (cur_src & PAGE_MASK) as usize;
        let dst_off = (cur_dst & PAGE_MASK) as usize;
        let chunk = rem.min(PAGE_SIZE - src_off).min(PAGE_SIZE - dst_off);

        let src_pin = if cur_src < USER_PROBE_VA {
            let Some(sp) = src_space else {
                status = STATUS_PARTIAL_COPY;
                break;
            };
            match fault_and_pin(sp, cur_src, false, src_is_current) {
                Ok(pinned) => Some(pinned),
                Err(_) => {
                    status = STATUS_PARTIAL_COPY;
                    break;
                }
            }
        } else {
            if previous_mode != 0 {
                status = STATUS_ACCESS_VIOLATION;
                break;
            }
            None
        };

        let dst_pin = if cur_dst < USER_PROBE_VA {
            let Some(sp) = dst_space else {
                status = STATUS_PARTIAL_COPY;
                break;
            };
            match fault_and_pin(sp, cur_dst, true, dst_is_current) {
                Ok(pinned) => Some(pinned),
                Err(_) => {
                    status = STATUS_PARTIAL_COPY;
                    break;
                }
            }
        } else {
            if previous_mode != 0 {
                status = STATUS_ACCESS_VIOLATION;
                break;
            }
            None
        };

        let src_ptr = match &src_pin {
            Some((_, pa)) => phys_to_virt(*pa).cast_const(),
            None => from_address.cast::<u8>().wrapping_add(copied),
        };
        let dst_ptr = match &dst_pin {
            Some((_, pa)) => phys_to_virt(*pa),
            None => to_address.cast::<u8>().wrapping_add(copied),
        };

        // SAFETY: user endpoints are pinned in PFN database until `dst_pin`/`src_pin` drop;
        // kernel endpoints are trusted per `previous_mode == 0`. Use `copy` in
        // case `from_process == to_process` and ranges overlap.
        unsafe { core::ptr::copy(src_ptr, dst_ptr, chunk) };

        drop(dst_pin);
        drop(src_pin);

        copied += chunk;
        cur_src += chunk as u64;
        cur_dst += chunk as u64;
        rem -= chunk;
    }

    if !return_size.is_null() {
        // SAFETY: per the contract.
        unsafe { return_size.write(copied) };
    }
    status
}

/// [`MmSecureVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmsecurevirtualmemory):
/// pin `[address, address + size)` in the current process's address space so it
/// cannot be freed, unmapped, or protected below `probe_mode` until
/// [`MmUnsecureVirtualMemory`].
#[allow(non_snake_case)]
pub(crate) extern "C" fn MmSecureVirtualMemory(
    address: *mut c_void,
    size: usize,
    probe_mode: u32,
) -> *mut c_void {
    if address.is_null() || size == 0 || !super::super::is_user_range(address.addr(), size) {
        return core::ptr::null_mut();
    }
    let start = page_down(address.addr() as u64);
    let Some(end) = (address.addr() as u64)
        .checked_add(size as u64)
        .and_then(page_up)
    else {
        return core::ptr::null_mut();
    };
    let Some(proc_ref) = process::active_address_space_ref() else {
        return core::ptr::null_mut();
    };
    let Some(space) = proc_ref.space() else {
        let Ok(h) = crate::rt::try_box(SecureHandle {
            process: None,
            id: 0,
        }) else {
            return core::ptr::null_mut();
        };
        return alloc::boxed::Box::into_raw(h).cast();
    };
    let id = {
        let mut inner = space.lock();
        if inner.torn_down {
            return core::ptr::null_mut();
        }
        let probe_check = crate::lib::memory::vad::SecureRange {
            id: 0,
            start,
            end,
            probe_mode,
        };
        // Verify range is currently covered by VADs with compatible protection.
        let mut va = start;
        while va < end {
            let Some(&vad) = inner.vad_containing(va) else {
                return core::ptr::null_mut();
            };
            if !probe_check.allows_protect(vad.protect) {
                return core::ptr::null_mut();
            }
            va = vad.end.min(end);
        }
        let Some(id) = inner.add_secure(start, end, probe_mode) else {
            return core::ptr::null_mut();
        };
        id
    };
    let Ok(h) = crate::rt::try_box(SecureHandle {
        process: Some(proc_ref.clone_ref()),
        id,
    }) else {
        space.lock().remove_secure(id);
        return core::ptr::null_mut();
    };
    alloc::boxed::Box::into_raw(h).cast()
}

/// [`MmUnsecureVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmunsecurevirtualmemory):
/// release a handle returned by [`MmSecureVirtualMemory`].
///
/// # Safety
/// `secure_handle` must have been returned by [`MmSecureVirtualMemory`] and not
/// already released.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmUnsecureVirtualMemory(secure_handle: *mut c_void) {
    if secure_handle.is_null() {
        return;
    }
    // SAFETY: per the contract; exclusive ownership of `SecureHandle`.
    let h = unsafe { alloc::boxed::Box::from_raw(secure_handle.cast::<SecureHandle>()) };
    if let Some(proc_ref) = &h.process
        && let Some(space) = proc_ref.space()
    {
        space.lock().remove_secure(h.id);
    }
}

/// [`MmRotatePhysicalView`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmrotatephysicalview):
/// rotate physical backing pages of a user virtual range (used by WDDM aperture
/// managers on discrete GPUs; unsupported on linear GOP/WARP adapters).
#[allow(non_snake_case)]
pub(crate) extern "C" fn MmRotatePhysicalView(
    _virtual_address: *mut c_void,
    _number_of_bytes: *mut usize,
    _new_mdl: *mut c_void,
    _direction: u32,
    _copy_function: *mut c_void,
    _context: *mut c_void,
) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}
