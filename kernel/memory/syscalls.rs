//! Syscall adapters for the Memory Manager (`memory`) subsystem.
//!
//! All 27 `memory` system services enter here: every caller pointer is
//! captured/written through the sealed `User*` wrappers before/after
//! calling into `memory::vm` / `memory::view` / `memory::pagefile`.

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::{PAGE_SIZE, pagefile, view, vm};
use crate::process::process;
use crate::syscall::capture::{
    Requestor, UserIn, UserInBuf, UserInOut, UserInOutBuf, UserOut, UserOutBuf, UserVa,
    nested_va_ptr_mut,
};
use core::mem::size_of;
use nk_memory::vad::{ALLOC_GRANULARITY, MIN_USER_VA, USER_PROBE_VA};
use nk_ntabi::io::{IO_STATUS_BLOCK, UNICODE_STRING};
use nk_ntabi::mm::{
    MEMORY_BASIC_INFORMATION, MEMORY_BASIC_INFORMATION_CLASS, MEMORY_IMAGE_INFORMATION,
    MEMORY_IMAGE_INFORMATION_CLASS, MEMORY_MAPPED_FILENAME_INFORMATION_CLASS, MEMORY_RANGE_ENTRY,
    MEMORY_REGION_INFORMATION, MEMORY_REGION_INFORMATION_CLASS, SECTION_BASIC_INFORMATION,
    SECTION_IMAGE_INFORMATION, VIEW_SHARE, VM_CFG_CALL_TARGET_INFORMATION, VM_PREFETCH_INFORMATION,
};
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;

// ---- Virtual memory allocation, protection, query, lock, write-watch ----

/// `NtAllocateVirtualMemory`.
pub(crate) fn allocate_virtual_memory(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserInOut<'_, UserVa>,
    zero_bits: usize,
    region_size: UserInOut<'_, usize>,
    allocation_type: u32,
    protect: u32,
) -> NtResult {
    let (req_base_ptr, base_out) = base_address.read_for_write()?;
    let req_base = req_base_ptr.addr() as u64;
    let (req_size, size_out) = region_size.read_for_write()?;
    let req_size = req_size as u64;
    let max_va = vm::zero_bits_ceiling(zero_bits)?;
    let (out_base, out_size) = vm::allocate_virtual_memory_core(
        rq,
        process_handle,
        req_base,
        req_size,
        allocation_type,
        protect,
        MIN_USER_VA,
        max_va,
        ALLOC_GRANULARITY,
        "NtAllocateVirtualMemory",
    )?;
    base_out.write(UserVa::from_u64(out_base))?;
    size_out.write(crate::rt::usize_from_u64(out_size))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtAllocateVirtualMemoryEx`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn allocate_virtual_memory_ex<'s>(
    rq: &'s Requestor<'s>,
    process_handle: Handle,
    base_address: UserInOut<'s, UserVa>,
    region_size: UserInOut<'s, usize>,
    allocation_type: u32,
    page_protection: u32,
    extended_parameters: UserInBuf<'s>,
    extended_parameter_count: u32,
) -> NtResult {
    let (req_base_ptr, base_out) = base_address.read_for_write()?;
    let req_base = req_base_ptr.addr() as u64;
    let (req_size, size_out) = region_size.read_for_write()?;
    let req_size = req_size as u64;

    let mut min_va = MIN_USER_VA;
    let mut max_va = USER_PROBE_VA;
    let mut align = ALLOC_GRANULARITY;

    if let Some(req) =
        extended_parameters.capture_mem_address_requirements(extended_parameter_count)?
    {
        if req.LowestStartingAddress != 0 {
            min_va = req.LowestStartingAddress.max(MIN_USER_VA);
        }
        if req.HighestEndingAddress != 0 {
            max_va = req
                .HighestEndingAddress
                .saturating_add(1)
                .min(USER_PROBE_VA);
        }
        if req.Alignment != 0 {
            align = req.Alignment;
        }
    }

    let (out_base, out_size) = vm::allocate_virtual_memory_core(
        rq,
        process_handle,
        req_base,
        req_size,
        allocation_type,
        page_protection,
        min_va,
        max_va,
        align,
        "NtAllocateVirtualMemoryEx",
    )?;
    base_out.write(UserVa::from_u64(out_base))?;
    size_out.write(crate::rt::usize_from_u64(out_size))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtFreeVirtualMemory`.
pub(crate) fn free_virtual_memory(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserInOut<'_, UserVa>,
    region_size: UserInOut<'_, usize>,
    free_type: u32,
) -> NtResult {
    let (req_base_ptr, base_out) = base_address.read_for_write()?;
    let req_base = req_base_ptr.addr() as u64;
    let (req_size, size_out) = region_size.read_for_write()?;
    let req_size = req_size as u64;
    let (out_base, out_size) =
        vm::free_virtual_memory_core(rq, process_handle, req_base, req_size, free_type)?;
    base_out.write(UserVa::from_u64(out_base))?;
    size_out.write(crate::rt::usize_from_u64(out_size))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtProtectVirtualMemory`.
pub(crate) fn protect_virtual_memory(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserInOut<'_, UserVa>,
    region_size: UserInOut<'_, usize>,
    new_protect: u32,
    old_protect: UserOut<'_, u32>,
) -> NtResult {
    let (req_base_ptr, base_out) = base_address.read_for_write()?;
    let req_base = req_base_ptr.addr() as u64;
    let (req_size, size_out) = region_size.read_for_write()?;
    let req_size = req_size as u64;
    let (start, len, first_old) =
        vm::protect_virtual_memory_core(rq, process_handle, req_base, req_size, new_protect)?;
    base_out.write(UserVa::from_u64(start))?;
    size_out.write(crate::rt::usize_from_u64(len))?;
    old_protect.write(first_old)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQueryVirtualMemory`.
pub(crate) fn query_virtual_memory(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserVa,
    memory_information_class: u32,
    memory_information: UserInOutBuf<'_>,
    memory_information_length: usize,
    return_length: UserOut<'_, usize>,
) -> NtResult {
    let va = (base_address.addr() as u64) & !(PAGE_SIZE as u64).wrapping_sub(1);
    if va >= USER_PROBE_VA {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_2));
    }
    let target =
        vm::TargetProcess::resolve::<process::ProcessQueryInformation>(rq, process_handle)?;
    let space = target.space()?;

    match memory_information_class {
        MEMORY_BASIC_INFORMATION_CLASS => {
            let needed = size_of::<MEMORY_BASIC_INFORMATION>();
            if memory_information_length < needed {
                return_length.write_opt(needed).ok();
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let info = vm::query_basic_info(space, va);
            memory_information
                .into_out()
                .write::<MEMORY_BASIC_INFORMATION>(info)?;
            return_length.write_opt(needed)?;
            Ok(NtSuccess::SUCCESS)
        }
        MEMORY_REGION_INFORMATION_CLASS => {
            let needed = size_of::<MEMORY_REGION_INFORMATION>();
            if memory_information_length < needed {
                return_length.write_opt(needed).ok();
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let info = vm::query_region_info(space, va)?;
            memory_information
                .into_out()
                .write::<MEMORY_REGION_INFORMATION>(info)?;
            return_length.write_opt(needed)?;
            Ok(NtSuccess::SUCCESS)
        }
        4 => {
            // `MemoryWorkingSetExInformation`
            const ENTRY_SZ: usize = 16;
            if memory_information_length < ENTRY_SZ
                || !memory_information_length.is_multiple_of(ENTRY_SZ)
            {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let count = (memory_information_length / ENTRY_SZ).min(4096);
            let total_bytes = count
                .checked_mul(ENTRY_SZ)
                .ok_or(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))?;
            let (mut raw, mut out) = memory_information.capture_for_write(total_bytes)?;
            vm::fill_working_set_ex(space, &mut raw);
            out.copy_from_slice(&raw)?;
            return_length.write_opt(total_bytes)?;
            Ok(NtSuccess::SUCCESS)
        }
        MEMORY_IMAGE_INFORMATION_CLASS => {
            let needed = size_of::<MEMORY_IMAGE_INFORMATION>();
            if memory_information_length < needed {
                return_length.write_opt(needed).ok();
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let info = vm::query_image_info(space, va)?;
            memory_information
                .into_out()
                .write::<MEMORY_IMAGE_INFORMATION>(info)?;
            return_length.write_opt(needed)?;
            Ok(NtSuccess::SUCCESS)
        }
        MEMORY_MAPPED_FILENAME_INFORMATION_CLASS => {
            let mut wide = vm::query_mapped_filename(space, va)?;
            let byte_len = wide
                .len()
                .checked_mul(2)
                .ok_or(nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
            let hdr_sz = size_of::<UNICODE_STRING>();
            let needed = hdr_sz
                .checked_add(byte_len)
                .and_then(|v| v.checked_add(2))
                .ok_or(nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
            return_length.write_opt(needed).ok();
            if memory_information_length < needed {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW));
            }
            memory_information.check_user_range(needed)?;
            let buf_va = memory_information
                .addr()
                .checked_add(hdr_sz)
                .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
            let us_len =
                u16::try_from(byte_len).map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
            let us_max_len = byte_len
                .checked_add(2)
                .and_then(|v| u16::try_from(v).ok())
                .ok_or(nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
            let hdr = UNICODE_STRING {
                Length: us_len,
                MaximumLength: us_max_len,
                Buffer: nested_va_ptr_mut(UserVa::from_usize(buf_va)),
            };
            let mut out = memory_information.into_out();
            out.write_unicode_string(hdr)?;
            if wide.try_reserve(1).is_err() {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            wide.push(0);
            let wide_bytes = nk_pod::as_bytes_slice(&wide);
            if out.write_slice_at(hdr_sz, wide_bytes).is_err() {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
            }
            Ok(NtSuccess::SUCCESS)
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtSetInformationVirtualMemory`.
pub(crate) fn set_information_virtual_memory(
    rq: &Requestor<'_>,
    process_handle: Handle,
    vm_information_class: u32,
    number_of_entries: usize,
    virtual_addresses: UserIn<'_, MEMORY_RANGE_ENTRY>,
    vm_information: UserInBuf<'_>,
    _vm_information_length: usize,
) -> NtResult {
    vm_information.ignore("prefetch/CFG information classes do not consume VmInformation");
    let _target = vm::TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    if number_of_entries > 0 && !virtual_addresses.is_null() {
        let _ = virtual_addresses.read()?;
    }
    match vm_information_class {
        VM_PREFETCH_INFORMATION | VM_CFG_CALL_TARGET_INFORMATION => Ok(NtSuccess::SUCCESS),
        4 => Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED)),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

fn lock_or_unlock_adapter(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserInOut<'_, UserVa>,
    region_size: UserInOut<'_, usize>,
    map_type: u32,
    lock: bool,
) -> NtResult {
    const MAP_PROCESS: u32 = 1;
    const MAP_SYSTEM: u32 = 2;

    if map_type == 0 || (map_type & !(MAP_PROCESS | MAP_SYSTEM)) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if base_address.is_null() || region_size.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if (map_type & MAP_SYSTEM) != 0 && !crate::security::access::has_privilege_id(4, rq) {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    let target = vm::TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    let (raw_base_ptr, base_out) = base_address.read_for_write()?;
    let (raw_size, size_out) = region_size.read_for_write()?;
    let (start, len) = vm::lock_or_unlock_range_core(
        &target,
        raw_base_ptr.addr() as u64,
        raw_size as u64,
        map_type,
        lock,
    )?;
    base_out.write(UserVa::from_u64(start))?;
    size_out.write(crate::rt::usize_from_u64(len))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtLockVirtualMemory`.
pub(crate) fn lock_virtual_memory(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserInOut<'_, UserVa>,
    region_size: UserInOut<'_, usize>,
    map_type: u32,
) -> NtResult {
    lock_or_unlock_adapter(
        rq,
        process_handle,
        base_address,
        region_size,
        map_type,
        true,
    )
}

/// `NtUnlockVirtualMemory`.
pub(crate) fn unlock_virtual_memory(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserInOut<'_, UserVa>,
    region_size: UserInOut<'_, usize>,
    map_type: u32,
) -> NtResult {
    lock_or_unlock_adapter(
        rq,
        process_handle,
        base_address,
        region_size,
        map_type,
        false,
    )
}

/// `NtGetWriteWatch`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn get_write_watch(
    rq: &Requestor<'_>,
    process_handle: Handle,
    flags: u32,
    base_address: UserVa,
    region_size: usize,
    mut user_address_array: UserOutBuf<'_>,
    entries_in_user_address_array: UserOut<'_, usize>,
    granularity: UserOut<'_, u32>,
) -> NtResult {
    const WRITE_WATCH_FLAG_RESET: u32 = 1;
    if (flags & !WRITE_WATCH_FLAG_RESET) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_2));
    }
    if user_address_array.is_null()
        || entries_in_user_address_array.is_null()
        || granularity.is_null()
        || region_size == 0
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let elem_sz = size_of::<UserVa>();
    let capacity = user_address_array
        .len_checked()?
        .checked_div(elem_sz)
        .unwrap_or(0);
    let collected = vm::get_write_watch_core(
        rq,
        process_handle,
        (flags & WRITE_WATCH_FLAG_RESET) != 0,
        base_address,
        region_size,
        capacity,
    )?;
    for (i, &addr) in collected.iter().enumerate() {
        let off = i
            .checked_mul(elem_sz)
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        user_address_array.write_at::<UserVa>(off, UserVa::from_u64(addr))?;
    }
    entries_in_user_address_array.write(collected.len())?;
    let page_size = u32::try_from(PAGE_SIZE).unwrap_or(u32::MAX);
    granularity.write(page_size)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtResetWriteWatch`.
pub(crate) fn reset_write_watch(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserVa,
    region_size: usize,
) -> NtResult {
    vm::reset_write_watch(rq, process_handle, base_address, region_size)
}

/// `NtReadVirtualMemory`.
pub(crate) fn read_virtual_memory(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserVa,
    mut buffer: UserOutBuf<'_>,
    number_of_bytes_to_read: usize,
    number_of_bytes_read: UserOut<'_, usize>,
) -> NtResult {
    let target = vm::TargetProcess::resolve::<process::ProcessVmRead>(rq, process_handle)?;
    let src_va = base_address.addr() as u64;
    if src_va
        .checked_add(number_of_bytes_to_read as u64)
        .is_none_or(|end| end > USER_PROBE_VA)
    {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    buffer.check_user_range(number_of_bytes_to_read)?;

    let (status, copied) =
        vm::read_virtual_memory_core(&target, src_va, number_of_bytes_to_read, |off, chunk| {
            buffer.write_slice_at(off, chunk)
        })?;
    number_of_bytes_read.write_opt(copied).ok();
    if nt_error(status) {
        Err(status.into())
    } else {
        NtSuccess::from_status(status)
    }
}

/// `NtWriteVirtualMemory`.
pub(crate) fn write_virtual_memory(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserVa,
    buffer: UserInBuf<'_>,
    number_of_bytes_to_write: usize,
    number_of_bytes_written: UserOut<'_, usize>,
) -> NtResult {
    let target = vm::TargetProcess::resolve::<process::ProcessVmWrite>(rq, process_handle)?;
    let dst_va = base_address.addr() as u64;
    if dst_va
        .checked_add(number_of_bytes_to_write as u64)
        .is_none_or(|end| end > USER_PROBE_VA)
    {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    buffer.check_user_range(number_of_bytes_to_write)?;

    let (status, copied) =
        vm::write_virtual_memory_core(&target, dst_va, number_of_bytes_to_write, |off, dst| {
            buffer.copy_to_slice_at(off, dst)
        })?;
    number_of_bytes_written.write_opt(copied).ok();
    if nt_error(status) {
        Err(status.into())
    } else {
        NtSuccess::from_status(status)
    }
}

/// `NtFlushInstructionCache`.
pub(crate) fn flush_instruction_cache(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserVa,
    length: usize,
) -> NtResult {
    vm::flush_instruction_cache(rq, process_handle, base_address, length)
}

/// `NtCreatePagingFile`.
pub(crate) fn create_paging_file(
    rq: &Requestor<'_>,
    page_file_name: UserIn<'_, UNICODE_STRING>,
    minimum_size: UserIn<'_, i64>,
    maximum_size: UserIn<'_, i64>,
    priority: u32,
) -> NtResult {
    if page_file_name.is_null() || minimum_size.is_null() || maximum_size.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    // SeCreatePagefilePrivilege (15)
    if !crate::security::access::has_privilege_id(15, rq) {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    let name = page_file_name.capture_unicode_string()?;
    let min_raw = minimum_size.read()?;
    if min_raw <= 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_2));
    }
    let max_raw = maximum_size.read()?;
    if max_raw < min_raw {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    }
    let st = pagefile::create_paging_file(
        &name,
        min_raw.cast_unsigned(),
        max_raw.cast_unsigned(),
        priority,
    );
    NtSuccess::from_status(st)
}

/// `NtOpenPartition`.
pub(crate) fn open_partition(
    rq: &Requestor<'_>,
    partition_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    if partition_handle.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let kernel_h = object_attributes
        .capture_oa()?
        .is_some_and(|oa| oa.attributes() & 0x200 != 0);
    let pending = vm::open_partition_core(rq, desired_access, kernel_h)?;
    pending.publish_to(partition_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtManagePartition`.
pub(crate) fn manage_partition(
    rq: &Requestor<'_>,
    target_handle: Handle,
    source_handle: Handle,
    partition_information_class: u32,
    mut partition_information: UserOutBuf<'_>,
    partition_information_length: u32,
) -> NtResult {
    vm::validate_manage_partition(
        rq,
        target_handle,
        source_handle,
        partition_information_class,
    )?;
    if partition_information_length > 0 && partition_information.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if partition_information_class == 0
        && !partition_information.is_null()
        && partition_information_length > 0
    {
        let n = (partition_information_length as usize).min(256);
        let zeros = [0u8; 256];
        if let Some(slice) = zeros.get(..n) {
            partition_information.copy_from_slice(slice)?;
        }
    }
    Ok(NtSuccess::SUCCESS)
}

// ---- Sections and mapped views ------------------------------------------

/// `NtCreateSection`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_section(
    rq: &Requestor<'_>,
    section_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    maximum_size: UserIn<'_, i64>,
    section_page_protection: u32,
    allocation_attributes: u32,
    file_handle: Handle,
) -> NtResult {
    let max_size_opt = match maximum_size.read_opt()? {
        Some(v) => {
            Some(u64::try_from(v).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?)
        }
        None => None,
    };
    let oa = object_attributes.capture_oa()?;
    let (pending, final_ob, existed) = view::create_section_core(
        rq,
        desired_access,
        oa,
        max_size_opt,
        section_page_protection,
        allocation_attributes,
        file_handle,
    )?;
    pending.publish_to(section_handle)?;
    final_ob.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtCreateSectionEx`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_section_ex(
    rq: &Requestor<'_>,
    section_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    maximum_size: UserIn<'_, i64>,
    section_page_protection: u32,
    allocation_attributes: u32,
    file_handle: Handle,
    extended_parameters: UserInBuf<'_>,
    _extended_parameter_count: u32,
) -> NtResult {
    extended_parameters.ignore("NtCreateSectionEx extended parameters are not yet processed");
    create_section(
        rq,
        section_handle,
        desired_access,
        object_attributes,
        maximum_size,
        section_page_protection,
        allocation_attributes,
        file_handle,
    )
}

/// `NtOpenSection`.
pub(crate) fn open_section(
    rq: &Requestor<'_>,
    section_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let Some(oa) = object_attributes.capture_oa()? else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    let pending = view::open_section_core(rq, desired_access, oa)?;
    pending.publish_to(section_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQuerySection`.
pub(crate) fn query_section(
    rq: &Requestor<'_>,
    section_handle: Handle,
    section_information_class: u32,
    mut section_information: UserOutBuf<'_>,
    section_information_length: usize,
    return_length: UserOut<'_, usize>,
) -> NtResult {
    match view::query_section_core(rq, section_handle, section_information_class)? {
        view::SectionQueryResult::Basic(info) => {
            let needed = size_of::<SECTION_BASIC_INFORMATION>();
            if section_information_length < needed {
                return_length.write_opt(needed).ok();
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            section_information.write::<SECTION_BASIC_INFORMATION>(info)?;
            return_length.write_opt(needed)?;
            Ok(NtSuccess::SUCCESS)
        }
        view::SectionQueryResult::Image(info) => {
            let needed = size_of::<SECTION_IMAGE_INFORMATION>();
            if section_information_length < needed {
                return_length.write_opt(needed).ok();
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            section_information.write::<SECTION_IMAGE_INFORMATION>(info)?;
            return_length.write_opt(needed)?;
            Ok(NtSuccess::SUCCESS)
        }
    }
}

/// `NtMapViewOfSection`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn map_view_of_section(
    rq: &Requestor<'_>,
    section_handle: Handle,
    process_handle: Handle,
    base_address: UserInOut<'_, UserVa>,
    zero_bits: usize,
    commit_size: usize,
    section_offset: UserInOut<'_, i64>,
    view_size: UserInOut<'_, usize>,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
) -> NtResult {
    view::map_view_of_section_core(
        rq,
        section_handle,
        process_handle,
        zero_bits,
        commit_size,
        inherit_disposition,
        allocation_type,
        win32_protect,
        || {
            let (req_base_ptr, base_out) = base_address.read_for_write()?;
            let (req_view_size, size_out) = view_size.read_for_write()?;
            let (req_offset_opt, offset_out) = section_offset.read_opt_for_write()?;
            Ok((
                req_base_ptr.addr() as u64,
                req_view_size as u64,
                req_offset_opt,
                (base_out, size_out, offset_out),
            ))
        },
        |(base_out, size_out, offset_out), out_base, out_size, aligned_off_opt| {
            base_out.write(UserVa::from_u64(out_base))?;
            size_out.write(crate::rt::usize_from_u64(out_size))?;
            if let Some(off) = aligned_off_opt {
                offset_out.write(off)?;
            }
            Ok(())
        },
    )
}

/// `NtMapViewOfSectionEx`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn map_view_of_section_ex(
    rq: &Requestor<'_>,
    section_handle: Handle,
    process_handle: Handle,
    base_address: UserInOut<'_, UserVa>,
    section_offset: UserInOut<'_, i64>,
    view_size: UserInOut<'_, usize>,
    allocation_type: u32,
    page_protection: u32,
    extended_parameters: UserInBuf<'_>,
    _extended_parameter_count: u32,
) -> NtResult {
    extended_parameters.ignore("NtMapViewOfSectionEx extended parameters are not yet processed");
    map_view_of_section(
        rq,
        section_handle,
        process_handle,
        base_address,
        0,
        0,
        section_offset,
        view_size,
        VIEW_SHARE,
        allocation_type,
        page_protection,
    )
}

/// `NtUnmapViewOfSection`.
pub(crate) fn unmap_view_of_section(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserVa,
) -> NtResult {
    view::unmap_view_of_section(rq, process_handle, base_address)
}

/// `NtUnmapViewOfSectionEx`.
pub(crate) fn unmap_view_of_section_ex(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserVa,
    flags: u32,
) -> NtResult {
    view::unmap_view_of_section_ex(rq, process_handle, base_address, flags)
}

/// `NtAreMappedFilesTheSame`.
pub(crate) fn are_mapped_files_the_same(
    rq: &Requestor<'_>,
    file1_mapped_as_an_image: UserVa,
    file2_mapped_as_file: UserVa,
) -> NtResult {
    view::are_mapped_files_the_same(rq, file1_mapped_as_an_image, file2_mapped_as_file)
}

/// `NtFlushVirtualMemory`.
pub(crate) fn flush_virtual_memory(
    rq: &Requestor<'_>,
    process_handle: Handle,
    base_address: UserInOut<'_, UserVa>,
    region_size: UserInOut<'_, usize>,
    io_status: UserOut<'_, IO_STATUS_BLOCK>,
) -> NtResult {
    let (req_base_ptr, base_out) = base_address.read_for_write()?;
    let (req_size, size_out) = region_size.read_for_write()?;
    let (flush_start, flush_len, iosb) = view::flush_virtual_memory_core(
        rq,
        process_handle,
        req_base_ptr.addr() as u64,
        req_size as u64,
    )?;
    base_out.write(UserVa::from_u64(flush_start)).ok();
    size_out.write(crate::rt::usize_from_u64(flush_len)).ok();
    if !io_status.is_null() {
        io_status.write_iosb(iosb).ok();
    }
    if nt_error(iosb.Status) {
        Err(iosb.Status.into())
    } else {
        NtSuccess::from_status(iosb.Status)
    }
}

/// `NtExtendSection`.
pub(crate) fn extend_section(
    rq: &Requestor<'_>,
    section_handle: Handle,
    new_section_size: UserInOut<'_, i64>,
) -> NtResult {
    let (req_raw, size_out) = new_section_size.read_for_write()?;
    let req = u64::try_from(req_raw).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_2))?;
    let final_size = view::extend_section_core(rq, section_handle, req)?;
    size_out.write(final_size as i64)?;
    Ok(NtSuccess::SUCCESS)
}
