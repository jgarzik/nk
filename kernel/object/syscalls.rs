//! Syscall adapters for the Object Manager (`object`) subsystem.
//!
//! All 37 `object` system services enter here: every caller pointer is
//! captured/written through the sealed `User*` wrappers before/after
//! calling into the `object` core.

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::{directory, event, keyed_event, object, private};
use crate::syscall::capture::{
    BoundarySpec, Requestor, UserCounted, UserIn, UserInBuf, UserInOut, UserOut, UserOutBuf, UserVa,
};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;

// ---- Events, mutants, semaphores, waits ---------------------------------

/// `NtCreateEvent`.
pub(crate) fn create_event(
    rq: &Requestor<'_>,
    event_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    event_type: u32,
    initial_state: u8,
) -> NtResult {
    if event_type > 1 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let oa = object_attributes.capture_oa()?;
    event::create_event_with_publish(
        rq,
        oa,
        desired_access,
        event_type,
        initial_state,
        |pending| pending.publish_to(event_handle),
    )
}

/// `NtOpenEvent`.
pub(crate) fn open_event(
    rq: &Requestor<'_>,
    event_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let pending = event::open_event_core(rq, desired_access, oa)?;
    pending.publish_to(event_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetEvent`.
pub(crate) fn set_event(
    rq: &Requestor<'_>,
    event_handle: Handle,
    previous_state: UserOut<'_, i32>,
) -> NtResult {
    let prev = event::set_event_core(rq, event_handle)?;
    previous_state.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetEventBoostPriority`.
pub(crate) fn set_event_boost_priority(rq: &Requestor<'_>, event_handle: Handle) -> NtResult {
    let _ = event::set_event_core(rq, event_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtResetEvent`.
pub(crate) fn reset_event(
    rq: &Requestor<'_>,
    event_handle: Handle,
    previous_state: UserOut<'_, i32>,
) -> NtResult {
    let prev = event::reset_event_core(rq, event_handle)?;
    previous_state.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtClearEvent`.
pub(crate) fn clear_event(rq: &Requestor<'_>, event_handle: Handle) -> NtResult {
    event::clear_event(rq, event_handle)
}

/// `NtWaitForSingleObject`.
pub(crate) fn wait_for_single_object(
    rq: &Requestor<'_>,
    handle: Handle,
    alertable: u8,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    let timeout_val = timeout.read_opt()?;
    event::wait_for_single_object_inner(rq, handle, alertable, timeout_val)
}

/// `NtWaitForMultipleObjects`.
pub(crate) fn wait_for_multiple_objects(
    rq: &Requestor<'_>,
    count: u32,
    handles: UserInBuf<'_>,
    wait_type: u32,
    alertable: u8,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    let (n, all) = event::wait_shape(count, wait_type)?;
    let mut raw_handles = [Handle::NULL; event::MAXIMUM_WAIT_HANDLES];
    let dst = raw_handles
        .get_mut(..n)
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_1))?;
    handles.copy_to_slice(nk_pod::as_bytes_slice_mut(dst))?;
    let timeout_val = timeout.read_opt()?;
    event::wait_on_handles(rq, dst, all, rq.mode(), alertable != 0, timeout_val)
}

/// `NtWaitForMultipleObjects32`.
pub(crate) fn wait_for_multiple_objects32(
    rq: &Requestor<'_>,
    count: u32,
    handles: UserInBuf<'_>,
    wait_type: u32,
    alertable: u8,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    let (n, all) = event::wait_shape(count, wait_type)?;
    let mut narrow = [0i32; event::MAXIMUM_WAIT_HANDLES];
    let narrow_slice = narrow
        .get_mut(..n)
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_1))?;
    handles.copy_to_slice(nk_pod::as_bytes_slice_mut(narrow_slice))?;
    let timeout_val = timeout.read_opt()?;
    let mut raw_handles = [Handle::NULL; event::MAXIMUM_WAIT_HANDLES];
    let dst = raw_handles
        .get_mut(..n)
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_1))?;
    for (wide, &narrow) in dst.iter_mut().zip(narrow_slice.iter()) {
        *wide = Handle::from_u64(i64::from(narrow).cast_unsigned());
    }
    event::wait_on_handles(rq, dst, all, rq.mode(), alertable != 0, timeout_val)
}

/// `NtCreateMutant`.
pub(crate) fn create_mutant(
    rq: &Requestor<'_>,
    mutant_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    initial_owner: u8,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    event::create_mutant_core(rq, desired_access, oa, initial_owner, |pending| {
        pending.publish_to(mutant_handle)
    })
}

/// `NtOpenMutant`.
pub(crate) fn open_mutant(
    rq: &Requestor<'_>,
    mutant_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let pending = event::open_mutant_core(rq, desired_access, oa)?;
    pending.publish_to(mutant_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtReleaseMutant`.
pub(crate) fn release_mutant(
    rq: &Requestor<'_>,
    mutant_handle: Handle,
    previous_count: UserOut<'_, i32>,
) -> NtResult {
    let prev = event::release_mutant_core(rq, mutant_handle)?;
    previous_count.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCreateSemaphore`.
pub(crate) fn create_semaphore(
    rq: &Requestor<'_>,
    semaphore_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    initial_count: i32,
    maximum_count: i32,
) -> NtResult {
    if maximum_count <= 0 || initial_count < 0 || initial_count > maximum_count {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let oa = object_attributes.capture_oa()?;
    event::create_semaphore_core(
        rq,
        desired_access,
        oa,
        initial_count,
        maximum_count,
        |pending| pending.publish_to(semaphore_handle),
    )
}

/// `NtOpenSemaphore`.
pub(crate) fn open_semaphore(
    rq: &Requestor<'_>,
    semaphore_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let pending = event::open_semaphore_core(rq, desired_access, oa)?;
    pending.publish_to(semaphore_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtReleaseSemaphore`.
pub(crate) fn release_semaphore(
    rq: &Requestor<'_>,
    semaphore_handle: Handle,
    release_count: i32,
    previous_count: UserOut<'_, i32>,
) -> NtResult {
    let prev = event::release_semaphore_core(rq, semaphore_handle, release_count)?;
    previous_count.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQueryEvent`.
pub(crate) fn query_event(
    rq: &Requestor<'_>,
    event_handle: Handle,
    event_information_class: u32,
    mut event_information: UserOutBuf<'_>,
    event_information_length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if event_information_class != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    let out = event::query_event_core(rq, event_handle)?;
    return_length.write_opt(8u32).ok();
    if event_information_length < 8 {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    event_information.copy_from_slice(&out)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtPulseEvent`.
pub(crate) fn pulse_event(
    rq: &Requestor<'_>,
    event_handle: Handle,
    previous_state: UserOut<'_, i32>,
) -> NtResult {
    let prev = event::pulse_event_core(rq, event_handle)?;
    previous_state.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSignalAndWaitForSingleObject`.
pub(crate) fn signal_and_wait_for_single_object(
    rq: &Requestor<'_>,
    signal_handle: Handle,
    wait_handle: Handle,
    alertable: u8,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    let timeout_val = timeout.read_opt()?;
    event::signal_and_wait_for_single_object_core(
        rq,
        signal_handle,
        wait_handle,
        alertable,
        timeout_val,
    )
}

/// `NtQueryMutant`.
pub(crate) fn query_mutant(
    rq: &Requestor<'_>,
    mutant_handle: Handle,
    info_class: u32,
    mut info: UserOutBuf<'_>,
    info_len: u32,
    return_len: UserOut<'_, u32>,
) -> NtResult {
    if info_class != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    let needed = u32::try_from(size_of::<event::MutantBasicInformation>()).unwrap_or(u32::MAX);
    if info_len < needed {
        return_len.write_opt(needed).ok();
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let out = event::query_mutant_core(rq, mutant_handle)?;
    info.write(out)?;
    return_len.write_opt(needed)?;
    Ok(NtSuccess::SUCCESS)
}

// ---- Directories, symbolic links, generic handle/object queries ---------

/// `NtCreateDirectoryObjectEx`: a directory in which a name it lacks is
/// looked for in the directory `shadow_directory_handle` is a handle to
/// (`crate::lib::object::tree`). Bit 0 of `flags` is accepted, and nothing was seen to
/// differ with it on Windows.
pub(crate) fn create_directory_object_ex(
    rq: &Requestor<'_>,
    directory_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    shadow_directory_handle: Handle,
    flags: u32,
) -> NtResult {
    if flags & !1 != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_5));
    }
    let shadow = if shadow_directory_handle.is_null() {
        None
    } else {
        Some(super::handle::lookup::<
            super::object::DirectoryBody,
            super::object::DirectorySearch,
        >(shadow_directory_handle, rq)?)
    };
    let oa = object_attributes.capture_oa()?;
    directory::create_directory_object_core(rq, desired_access, oa, shadow.as_deref(), |pending| {
        match pending {
            Some(p) => p.publish_to(directory_handle),
            None => directory_handle.write(Handle::NULL),
        }
    })
}

/// `NtCreateDirectoryObject`.
pub(crate) fn create_directory_object(
    rq: &Requestor<'_>,
    directory_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    create_directory_object_ex(
        rq,
        directory_handle,
        desired_access,
        object_attributes,
        Handle::NULL,
        0,
    )
}

/// `NtOpenDirectoryObject`.
pub(crate) fn open_directory_object(
    rq: &Requestor<'_>,
    directory_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let pending = directory::open_directory_object_core(rq, desired_access, oa)?;
    pending.publish_to(directory_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQueryDirectoryObject`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_directory_object(
    rq: &Requestor<'_>,
    directory_handle: Handle,
    mut buffer: UserOutBuf<'_>,
    length: u32,
    return_single_entry: u8,
    restart_scan: u8,
    context: UserInOut<'_, u32>,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if rq.is_user() && length > 0 {
        buffer.probe_write(length as usize, 1)?;
    }
    let dir = directory::lookup_directory_for_query(rq, directory_handle)?;
    let (start_idx, context_out) = if restart_scan != 0 {
        (0usize, context.into_out())
    } else {
        let (c, out) = context.read_for_write()?;
        (c as usize, out)
    };
    let page = match directory::build_directory_page(
        &dir,
        start_idx,
        buffer.addr(),
        length,
        return_single_entry != 0,
    ) {
        Ok(page) => page,
        Err(directory::DirectoryPageErr::NoMoreEntries) => {
            context_out
                .ignore("NtQueryDirectoryObject leaves Context unchanged on no more entries");
            return_length.write_opt(0u32).ok();
            return Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES));
        }
        Err(directory::DirectoryPageErr::BufferTooSmall(needed)) => {
            if return_single_entry == 0 {
                context_out.ignore(
                    "NtQueryDirectoryObject leaves Context unchanged when no entry fits in multi-entry mode",
                );
                return_length.write_opt(0u32)?;
                return Ok(NtSuccess::MORE_ENTRIES);
            }
            context_out
                .ignore("NtQueryDirectoryObject leaves Context unchanged on buffer too small");
            if let Some(n) = needed {
                return_length.write_opt(n).ok();
            }
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        Err(directory::DirectoryPageErr::Status(err)) => {
            context_out.ignore("NtQueryDirectoryObject failed before writing Context");
            return Err(err);
        }
    };
    buffer.copy_from_slice(&page.bytes)?;
    context_out.write(page.next_ctx)?;
    return_length.write_opt(page.total_u32)?;
    Ok(if page.has_more {
        NtSuccess::MORE_ENTRIES
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtCreateSymbolicLinkObject`.
pub(crate) fn create_symbolic_link_object(
    rq: &Requestor<'_>,
    link_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    link_target: UserIn<'_, UNICODE_STRING>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    let (target, target_max_len) = link_target.capture_symbolic_link_target()?;
    directory::create_symbolic_link_object_core(
        rq,
        desired_access,
        oa,
        &target,
        target_max_len,
        |pending| pending.publish_to(link_handle),
    )
}

/// `NtOpenSymbolicLinkObject`.
pub(crate) fn open_symbolic_link_object(
    rq: &Requestor<'_>,
    link_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    let pending = directory::open_symbolic_link_object_core(rq, desired_access, oa)?;
    pending.publish_to(link_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQuerySymbolicLinkObject`.
pub(crate) fn query_symbolic_link_object(
    rq: &Requestor<'_>,
    link_handle: Handle,
    link_target: UserInOut<'_, UNICODE_STRING>,
    returned_length: UserOut<'_, u32>,
) -> NtResult {
    let (target, stored_max_len) = directory::query_symbolic_link_target(rq, link_handle)?;
    let (mut out_us, mut buf_out, link_target_out) = link_target.open_target_buf()?;
    let bytes_len = target
        .len()
        .checked_mul(2)
        .ok_or(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
    let bytes_len_u16 =
        u16::try_from(bytes_len).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
    let needed = u32::from(stored_max_len.max(bytes_len_u16));
    returned_length.write_opt(needed)?;
    if u32::from(out_us.MaximumLength) < needed {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    if bytes_len > 0 {
        buf_out.copy_from_slice(nk_pod::as_bytes_slice(&target))?;
    }
    if bytes_len
        .checked_add(2)
        .is_some_and(|with_nul| usize::from(out_us.MaximumLength) >= with_nul)
    {
        buf_out.write_slice_at(bytes_len, &[0u8; 2]).ok();
    }
    out_us.Length = bytes_len_u16;
    link_target_out.write_unicode_string(out_us)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetInformationSymbolicLink`.
pub(crate) fn set_information_symbolic_link(
    rq: &Requestor<'_>,
    link_handle: Handle,
    link_information_class: u32,
    link_information: UserInBuf<'_>,
    link_information_length: u32,
) -> NtResult {
    const SYMBOLIC_LINK_GLOBAL_INFORMATION: u32 = 1;
    const SYMBOLIC_LINK_ACCESS_MASK: u32 = 2;
    match link_information_class {
        SYMBOLIC_LINK_GLOBAL_INFORMATION | SYMBOLIC_LINK_ACCESS_MASK => {
            if link_information_length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let mut raw = [0u8; 4];
            link_information.copy_to_slice(&mut raw)?;
            let value = u32::from_le_bytes(raw);
            directory::set_information_symbolic_link_core(
                rq,
                link_handle,
                link_information_class,
                value,
            )
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtDuplicateObject`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn duplicate_object(
    rq: &Requestor<'_>,
    source_process_handle: Handle,
    source_handle: Handle,
    target_process_handle: Handle,
    target_handle: UserOut<'_, Handle>,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
) -> NtResult {
    directory::duplicate_object_core(
        rq,
        source_process_handle,
        source_handle,
        target_process_handle,
        |pending| pending.publish_to_opt(target_handle),
        desired_access,
        handle_attributes,
        options,
    )
}

/// `NtQueryObject`.
pub(crate) fn query_object(
    rq: &Requestor<'_>,
    object_handle: Handle,
    class: u32,
    mut information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let info_va = information.addr();
    directory::query_object_core(
        rq,
        object_handle,
        class,
        info_va,
        length,
        |bytes| information.copy_from_slice(bytes),
        |needed| return_length.write_opt(needed),
    )
}

/// `NtMakeTemporaryObject`.
pub(crate) fn make_temporary_object(rq: &Requestor<'_>, handle: Handle) -> NtResult {
    directory::make_temporary_object(rq, handle)
}

/// `NtMakePermanentObject`.
pub(crate) fn make_permanent_object(rq: &Requestor<'_>, handle: Handle) -> NtResult {
    directory::make_permanent_object(rq, handle)
}

/// `NtSetInformationObject`.
pub(crate) fn set_information_object(
    rq: &Requestor<'_>,
    handle: Handle,
    object_information_class: u32,
    object_information: UserInBuf<'_>,
    object_information_length: u32,
) -> NtResult {
    const OBJECT_HANDLE_FLAG_INFORMATION: u32 = 4;
    const OBJECT_SESSION_INFORMATION: u32 = 5;
    const OBJECT_SESSION_OBJECT_INFORMATION: u32 = 6;
    match object_information_class {
        OBJECT_HANDLE_FLAG_INFORMATION => {
            if object_information_length != 2 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let mut flags = [0u8; 2];
            object_information.copy_to_slice(&mut flags)?;
            let [inherit, protect] = flags;
            directory::set_handle_flag_information(rq, handle, inherit != 0, protect != 0)
        }
        OBJECT_SESSION_INFORMATION => directory::set_session_information(rq, handle, false),
        OBJECT_SESSION_OBJECT_INFORMATION => directory::set_session_information(rq, handle, true),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtAllocateReserveObject`.
pub(crate) fn allocate_reserve_object(
    rq: &Requestor<'_>,
    memory_reserve_handle: UserOut<'_, Handle>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    reserve_type: u32,
) -> NtResult {
    if reserve_type > 1 || memory_reserve_handle.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let oa = object_attributes.capture_oa()?;
    let pending = directory::allocate_reserve_object_core(rq, oa, reserve_type)?;
    pending.publish_to(memory_reserve_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCompareObjects`.
pub(crate) fn compare_objects(
    rq: &Requestor<'_>,
    first_handle: Handle,
    second_handle: Handle,
) -> NtResult {
    object::compare_objects(rq, first_handle, second_handle)
}

// ---- Private namespaces -------------------------------------------------

/// `NtCreatePrivateNamespace`.
pub(crate) fn create_private_namespace(
    rq: &Requestor<'_>,
    namespace_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    boundary_descriptor: UserCounted<'_, BoundarySpec>,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let bytes = boundary_descriptor
        .capture_descriptor()?
        .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    let pending = private::create_private_namespace_core(rq, desired_access, oa, &bytes)?;
    pending.publish_to(namespace_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtOpenPrivateNamespace`.
pub(crate) fn open_private_namespace(
    rq: &Requestor<'_>,
    namespace_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    boundary_descriptor: UserCounted<'_, BoundarySpec>,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let bytes = boundary_descriptor
        .capture_descriptor()?
        .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    let pending = private::open_private_namespace_core(rq, desired_access, oa, &bytes)?;
    pending.publish_to(namespace_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtDeletePrivateNamespace`.
pub(crate) fn delete_private_namespace(rq: &Requestor<'_>, namespace_handle: Handle) -> NtResult {
    private::delete_private_namespace(rq, namespace_handle)
}

/// `NtCreateKeyedEvent`.
pub(crate) fn create_keyed_event(
    rq: &Requestor<'_>,
    event_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    flags: u32,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    keyed_event::create(rq, desired_access, oa, flags, |pending| {
        pending.publish_to(event_handle)
    })
}

/// `NtOpenKeyedEvent`.
pub(crate) fn open_keyed_event(
    rq: &Requestor<'_>,
    event_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    keyed_event::open(rq, desired_access, oa)?.publish_to(event_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtWaitForKeyedEvent`.
pub(crate) fn wait_for_keyed_event(
    rq: &Requestor<'_>,
    event_handle: Handle,
    key: UserVa,
    alertable: u8,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    keyed_event::meet(
        rq,
        event_handle,
        crate::lib::object::keyed::Side::Waits,
        key.addr(),
        alertable != 0,
        || timeout.read_opt(),
    )
}

/// `NtReleaseKeyedEvent`.
pub(crate) fn release_keyed_event(
    rq: &Requestor<'_>,
    event_handle: Handle,
    key: UserVa,
    alertable: u8,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    keyed_event::meet(
        rq,
        event_handle,
        crate::lib::object::keyed::Side::Releases,
        key.addr(),
        alertable != 0,
        || timeout.read_opt(),
    )
}
