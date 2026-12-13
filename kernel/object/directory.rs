//! Directory objects by handle: `ZwCreateDirectoryObject`,
//! `ZwMakeTemporaryObject`. The directories themselves are the
//! namespace's (`ob`).

#![allow(non_snake_case)]

use super::handle::{self, OBJ_KERNEL_HANDLE};
use super::object::{self, ObRef};
use crate::syscall::capture::{Requestor, UserIn, UserInBuf, UserInOut, UserOut, UserOutBuf};
#[cfg(feature = "selftest")]
use core::ffi::c_void;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_object::handles::Attributes;

/// Object attributes (`wdm.h`).
use nk_ntabi::ob::{
    OBJ_EXCLUSIVE, OBJ_FORCE_ACCESS_CHECK, OBJ_INHERIT, OBJ_OPENIF, OBJ_OPENLINK, OBJ_PERMANENT,
};

/// Whether the object `body` is of the type `ty`.
///
/// # Safety
/// The caller holds a reference to `body`.
#[allow(dead_code)]
pub(super) unsafe fn is(body: *mut u8, ty: &'static object::ObjectType) -> bool {
    // SAFETY: per the contract.
    core::ptr::eq(unsafe { object::type_of(body) }, ty)
}

/// `NtCreateDirectoryObjectEx`: create a directory object (optional shadow
/// directory ignored on NK; delegates to [`create_directory_object`]).
pub(crate) fn create_directory_object_ex(
    rq: &Requestor<'_>,
    directory_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    _shadow_directory_handle: Handle,
    _flags: u32,
) -> NtResult {
    create_directory_object(rq, directory_handle, desired_access, object_attributes)
}

/// [`ZwCreateDirectoryObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatedirectoryobject):
/// make a directory object and give a handle to it, granted the access
/// asked for. With a name in the attributes the directory is an entry
/// of the namespace, at that path from the root or from the
/// attributes' root directory; without, it is reached by its handle
/// alone. `OBJ_PERMANENT` makes it permanent: a temporary directory
/// loses its name when its last handle closes. A name that is taken is
/// `STATUS_OBJECT_NAME_COLLISION`; with `OBJ_OPENIF`, and a directory
/// having the name, that directory is opened and the status is
/// `STATUS_OBJECT_NAME_EXISTS`.
///
/// The handle is written when the attributes were acceptable: null if
/// the directory could then not be made or named, as the pinned
/// kernel's `ObpCreateDirectoryObject` leaves it.
///
/// `OBJ_OPENLINK` is invalid for a directory, as on Windows. `OBJ_EXCLUSIVE`
/// is refused with `STATUS_NOT_IMPLEMENTED`. An explicit or inherited
/// security descriptor is attached via `se::assign_created_sd_from_oa`.
pub(crate) fn create_directory_object(
    rq: &Requestor<'_>,
    directory_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let (root, name, attributes) = match oa.as_ref() {
        Some(oa) => {
            if oa.attributes() & OBJ_OPENLINK != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if oa.attributes() & OBJ_EXCLUSIVE != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
            }
            (
                oa.root(),
                oa.name().map(|n| n.to_vec()).unwrap_or_default(),
                oa.attributes(),
            )
        }
        None => (core::ptr::null_mut(), alloc::vec::Vec::new(), 0),
    };
    let assigned_sd = crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        true,
        &object::DIRECTORY_TYPE.generic_mapping_copy(),
        rq,
    );
    let (held, existed, granted) = match assigned_sd {
        Ok(sd_bytes) => {
            let start = match super::resolve_namespace_root(
                nk_ntabi::ob::Handle::from_raw(root),
                name.is_empty(),
                rq,
            ) {
                Ok(start) => start,
                Err(status) => {
                    directory_handle.write(Handle::NULL).ok();
                    return Err(status.into());
                }
            };
            let made = super::create_directory_with_sd_ref(
                start.as_ref(),
                &name,
                attributes & OBJ_PERMANENT != 0,
                attributes & OBJ_OPENIF != 0,
                sd_bytes.as_deref(),
                rq,
            );
            drop(start);
            let (held, existed) = match made {
                Ok(made) => made,
                Err(status) => {
                    if crate::debug::trace_miss() {
                        kprintln!(
                            "ob-miss: pid={} NtCreateDirectoryObject(\"{}\", root={root:p}) -> {:#x}",
                            crate::process::process::current_pid(),
                            alloc::string::String::from_utf16_lossy(&name),
                            status.cast_unsigned()
                        );
                    }
                    directory_handle.write(Handle::NULL).ok();
                    return Err(status.into());
                }
            };
            let granted = if existed {
                match super::check_access_typed(
                    &held,
                    desired_access,
                    rq,
                    attributes & OBJ_FORCE_ACCESS_CHECK != 0,
                ) {
                    Ok(g) => g,
                    Err(status) => {
                        directory_handle.write(Handle::NULL).ok();
                        return Err(status.into());
                    }
                }
            } else {
                object::DIRECTORY_TYPE.resolve_access(desired_access)
            };
            (held, existed, granted)
        }
        Err(sd_err) if attributes & OBJ_OPENIF != 0 && !name.is_empty() => {
            match super::open_by_name_typed::<object::DirectoryBody>(
                nk_ntabi::ob::Handle::from_raw(root),
                &name,
                attributes,
                desired_access,
                rq,
            ) {
                Ok((held, granted)) => (held, true, granted),
                Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => {
                    directory_handle.write(Handle::NULL).ok();
                    return Err(sd_err.into());
                }
                Err(status) => {
                    directory_handle.write(Handle::NULL).ok();
                    return Err(status.into());
                }
            }
        }
        Err(status) => {
            directory_handle.write(Handle::NULL).ok();
            return Err(status.into());
        }
    };
    // Keep `held` (and any lookup `name_pin`) alive across reservation.
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        granted,
        Attributes {
            inherit: attributes & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        handle::is_kernel_handle_open(rq, attributes),
    );
    match pending {
        Ok(pending) => {
            if let Err(status) = pending.publish_to(directory_handle) {
                if !existed && !name.is_empty() {
                    // No handle was ever published: undo the namespace entry
                    // (including `OBJ_PERMANENT`).
                    super::make_temporary_ref(&held);
                }
                return Err(status.into());
            }
            Ok(if existed {
                NtSuccess::OBJECT_NAME_EXISTS
            } else {
                NtSuccess::SUCCESS
            })
        }
        Err(status) => {
            if !existed && !name.is_empty() {
                super::make_temporary_ref(&held);
            }
            drop(held);
            directory_handle.write(Handle::NULL).ok();
            Err(status.into())
        }
    }
}

/// Write a 64-bit `UNICODE_STRING` header (`Length`, `MaximumLength`, 4-byte
/// zero pad, `Buffer`) into `dst[..16]` with no uninitialized padding bytes.
fn write_unicode_header(dst: &mut [u8], len: u16, max_len: u16, buf_va: usize) {
    dst[0..2].copy_from_slice(&len.to_le_bytes());
    dst[2..4].copy_from_slice(&max_len.to_le_bytes());
    dst[4..8].fill(0);
    dst[8..16].copy_from_slice(&(buf_va as u64).to_le_bytes());
}

/// [`ZwMakeTemporaryObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmaketemporaryobject):
/// the object the handle names is no longer permanent, so its name
/// goes when its last handle closes. Kernel mode's handle is asked
/// for no access; user mode requires `DELETE`.
pub(crate) fn make_temporary_object(rq: &Requestor<'_>, handle: Handle) -> NtResult {
    const DELETE: u32 = 0x0001_0000;
    let (held, _) = handle::reference_for(handle.as_u64(), None, DELETE, rq)?;
    if held.has_name() {
        held.make_temporary();
    }
    Ok(NtSuccess::SUCCESS)
}

/// [`NtMakePermanentObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/):
/// mark the named object referenced by `handle` permanent (`OBJ_PERMANENT`).
pub(crate) fn make_permanent_object(rq: &Requestor<'_>, handle: Handle) -> NtResult {
    if rq.is_user()
        && !crate::security::access::has_privilege_id(
            nk_security::token::SE_CREATE_PERMANENT_PRIVILEGE,
            rq,
        )
    {
        return Err(nk_ntabi::nt_err!(
            nk_ntabi::status::STATUS_PRIVILEGE_NOT_HELD
        ));
    }
    let (held, _) = handle::reference_for(handle.as_u64(), None, 0, rq)?;
    super::make_permanent(&held);
    Ok(NtSuccess::SUCCESS)
}

/// [`NtSetInformationObject`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntsetinformationobject):
/// set a handle's inherit and protect-from-close flags
/// (`ObjectHandleFlagInformation`), or mark a directory as a session's
/// (`ObjectSessionInformation`, `ObjectSessionObjectInformation`).
/// Statuses and their order are Windows 10's as measured
/// (`ob.set-information`): the class and, for the flags, the length are
/// judged before the handle; the flags are two bytes exactly, of which
/// any that is not zero is a yes; a handle that is none is
/// `STATUS_ACCESS_DENIED` for the flags. The session classes ask for
/// `SeTcbPrivilege` before anything else and for a directory after it.
///
/// NK keeps nothing per session in a directory, so the session classes
/// change nothing once the caller and the handle have passed.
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
            let st = handle::set_attributes(
                handle.as_u64(),
                Attributes {
                    inherit: flags[0] != 0,
                    protect_from_close: flags[1] != 0,
                },
                rq,
            );
            if st == STATUS_INVALID_HANDLE {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            NtSuccess::from_status(st)
        }
        OBJECT_SESSION_INFORMATION | OBJECT_SESSION_OBJECT_INFORMATION => {
            let tcb = nk_ntabi::se::LUID {
                LowPart: u32::try_from(nk_security::token::SE_TCB_PRIVILEGE).unwrap_or(u32::MAX),
                HighPart: 0,
            };
            if !crate::security::access::single_privilege_check(tcb, rq.mode()) {
                return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
            }
            handle::lookup::<object::DirectoryBody, handle::NoAccess>(handle, rq)?;
            Ok(NtSuccess::SUCCESS)
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// [`NtOpenDirectoryObject`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntopendirectoryobject).
pub(crate) fn open_directory_object(
    rq: &Requestor<'_>,
    directory_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    if name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    }
    let (found, granted) = match super::open_by_name_typed::<object::DirectoryBody>(
        nk_ntabi::ob::Handle::from_raw(root),
        &name,
        oa_attrs,
        desired_access,
        rq,
    ) {
        Ok(res) => res,
        Err(st) => {
            if crate::debug::trace_miss() {
                kprintln!(
                    "ob-miss: pid={} NtOpenDirectoryObject(\"{}\") -> {:#x}",
                    crate::process::process::current_pid(),
                    alloc::string::String::from_utf16_lossy(&name),
                    st.cast_unsigned()
                );
            }
            return Err(st.into());
        }
    };
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &found,
        granted,
        Attributes {
            inherit: (oa_attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(directory_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtOpenSymbolicLinkObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopensymboliclinkobject).
pub(crate) fn open_symbolic_link_object(
    rq: &Requestor<'_>,
    link_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    if name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    }
    // Opening a symbolic link itself always stops at the final link (`OBJ_OPENLINK`).
    let (found, granted) = match super::open_by_name_typed::<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK>(
        nk_ntabi::ob::Handle::from_raw(root),
        &name,
        oa_attrs | OBJ_OPENLINK,
        desired_access,
        rq,
    ) {
        Ok(res) => res,
        Err(st) => {
            if crate::debug::trace_miss() {
                kprintln!(
                    "ob-miss: pid={} NtOpenSymbolicLinkObject(\"{}\") -> {:#x}",
                    crate::process::process::current_pid(),
                    alloc::string::String::from_utf16_lossy(&name),
                    st.cast_unsigned()
                );
            }
            return Err(st.into());
        }
    };
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &found,
        granted,
        Attributes {
            inherit: (oa_attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(link_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtQuerySymbolicLinkObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwquerysymboliclinkobject).
pub(crate) fn query_symbolic_link_object(
    rq: &Requestor<'_>,
    link_handle: Handle,
    link_target: UserInOut<'_, UNICODE_STRING>,
    returned_length: UserOut<'_, u32>,
) -> NtResult {
    let held = handle::lookup::<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK, object::SymbolicLinkQuery>(
        link_handle,
        rq,
    )?;
    let (mut out_us, mut buf_out, link_target_out) = link_target.open_target_buf()?;
    let sl = held.as_ptr();
    let link_target_ptr = sl
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::ob::OBJECT_SYMBOLIC_LINK,
            LinkTarget
        ))
        .cast::<UNICODE_STRING>();
    // SAFETY: `held` is a live `OBJECT_SYMBOLIC_LINK` whose `LinkTarget` is initialized.
    let target = unsafe { crate::rtl::copy_unicode(link_target_ptr) };
    let bytes_len = target.len() * 2;
    let bytes_len_u16 = u16::try_from(bytes_len).map_err(|_| STATUS_NAME_TOO_LONG)?;
    let needed = u32::from(bytes_len_u16) + 2;
    returned_length.write_opt(needed)?;
    if usize::from(out_us.MaximumLength) < bytes_len {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    if bytes_len > 0 {
        buf_out.copy_from_slice(nk_pod::as_bytes_slice(&target))?;
    }
    if usize::from(out_us.MaximumLength) >= bytes_len + 2 {
        buf_out.write_slice_at(bytes_len, &[0u8; 2]).ok();
    }
    out_us.Length = bytes_len_u16;
    link_target_out.write_unicode_string(out_us)?;
    Ok(NtSuccess::SUCCESS)
}

/// `OBJECT_DIRECTORY_INFORMATION` (`ntifs.h`, 32 bytes on 64-bit Windows).
#[repr(C)]
#[derive(Clone, Copy)]
struct ObjectDirectoryInformation {
    name: nk_ntabi::io::UNICODE_STRING,
    type_name: nk_ntabi::io::UNICODE_STRING,
}

/// [`NtQueryDirectoryObject`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntquerydirectoryobject).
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
    let dir =
        handle::lookup::<object::DirectoryBody, object::DirectoryQuery>(directory_handle, rq)?
            .into_inner();
    let (start_idx, context_out) = if restart_scan != 0 {
        (0usize, context.into_out())
    } else {
        let (c, out) = context.read_for_write()?;
        (c as usize, out)
    };
    let rec_size = size_of::<ObjectDirectoryInformation>();
    let avail = length as usize;
    let page = match super::list_directory_page(
        &dir,
        start_idx,
        rec_size,
        avail,
        return_single_entry != 0,
    ) {
        Ok(page) => page,
        Err(STATUS_NO_MORE_ENTRIES) => {
            return_length.write_opt(0u32).ok();
            return Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES));
        }
        Err(st) => return Err(st.into()),
    };
    if page.entries.is_empty() {
        if let Some(needed) = page.needed_if_empty {
            return_length.write_opt(needed).ok();
        }
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    let chosen = page.entries.len();
    let str_bytes: usize = page
        .entries
        .iter()
        .map(|e| (e.name.len() + 1) * 2 + (e.type_name.len() + 1) * 2)
        .sum();
    let total = (chosen + 1) * rec_size + str_bytes;
    let mut out = crate::rt::try_zeroed_bytes(total)?;
    let mut str_off = (chosen + 1) * rec_size;
    let base_va = buffer.addr();
    if base_va.checked_add(total).is_none() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    for (i, entry) in page.entries.iter().enumerate() {
        let name = &entry.name;
        let ty = &entry.type_name;
        let name_bytes = name.len() * 2;
        let ty_bytes = ty.len() * 2;
        let name_va = base_va + str_off;
        for (j, &u) in name.iter().enumerate() {
            out[str_off + j * 2..str_off + j * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        str_off += name_bytes + 2;
        let ty_va = base_va + str_off;
        for (j, &u) in ty.iter().enumerate() {
            out[str_off + j * 2..str_off + j * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        str_off += ty_bytes + 2;
        let rec_off = i * rec_size;
        let name_len = u16::try_from(name_bytes).map_err(|_| STATUS_NAME_TOO_LONG)?;
        let name_max = u16::try_from(name_bytes + 2).map_err(|_| STATUS_NAME_TOO_LONG)?;
        let ty_len = u16::try_from(ty_bytes).map_err(|_| STATUS_NAME_TOO_LONG)?;
        let ty_max = u16::try_from(ty_bytes + 2).map_err(|_| STATUS_NAME_TOO_LONG)?;
        write_unicode_header(&mut out[rec_off..rec_off + 16], name_len, name_max, name_va);
        write_unicode_header(&mut out[rec_off + 16..rec_off + 32], ty_len, ty_max, ty_va);
    }
    // Note: slot `chosen` is already zeroed as the null terminator entry.
    buffer.copy_from_slice(&out)?;
    let next_ctx = u32::try_from(start_idx + chosen).unwrap_or(u32::MAX);
    context_out.write(next_ctx)?;
    let total_u32 = u32::try_from(total).map_err(|_| STATUS_BUFFER_TOO_SMALL)?;
    return_length.write_opt(total_u32)?;
    Ok(if page.has_more {
        NtSuccess::MORE_ENTRIES
    } else {
        NtSuccess::SUCCESS
    })
}

/// [`NtCreateSymbolicLinkObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatesymboliclinkobject).
pub(crate) fn create_symbolic_link_object(
    rq: &Requestor<'_>,
    link_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    link_target: UserIn<'_, nk_ntabi::io::UNICODE_STRING>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let target = link_target.capture_unicode_string()?;
    let name = oa.name().map(|n| n.to_vec()).unwrap_or_default();
    if name.is_empty() || target.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    }
    let sd = crate::security::assign_created_sd_from_oa(
        Some(&oa),
        false,
        &object::SYMBOLIC_LINK_TYPE.generic_mapping_copy(),
        rq,
    )?;
    let start = super::resolve_namespace_root(oa.root_handle(), false, rq)?;
    let (pending_name, existed, granted) = match super::create_link_as(
        start.as_ref(),
        &name,
        &target,
        oa.attributes() & OBJ_PERMANENT != 0,
        sd.as_deref(),
        rq,
    ) {
        Ok(b) => (
            // SAFETY: `create_link_as` returned one caller reference to a
            // newly inserted `SYMBOLIC_LINK_TYPE` object.
            super::PendingName::named(unsafe {
                ObRef::<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK>::adopt_typed(b.cast())
            }),
            false,
            object::SYMBOLIC_LINK_TYPE.resolve_access(desired_access),
        ),
        Err(STATUS_OBJECT_NAME_COLLISION) if oa.attributes() & OBJ_OPENIF != 0 => {
            let (existing, granted) =
                super::open_by_name_typed::<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK>(
                    nk_ntabi::ob::Handle::from_raw(oa.root()),
                    &name,
                    oa.attributes() | OBJ_OPENLINK,
                    desired_access,
                    rq,
                )?;
            (super::PendingName::untracked(existing), true, granted)
        }
        Err(st) => {
            if crate::debug::trace_miss() {
                kprintln!(
                    "ob-miss: pid={} NtCreateSymbolicLinkObject(name={:?}, target={:?}, attrs={:#x}) -> {:#x}",
                    crate::process::process::current_pid(),
                    alloc::string::String::from_utf16_lossy(&name),
                    alloc::string::String::from_utf16_lossy(&target),
                    oa.attributes(),
                    st.cast_unsigned()
                );
            }
            return Err(st.into());
        }
    };
    drop(start);
    let kernel_handle = handle::is_kernel_handle_open(rq, oa.attributes());
    // Keep `pending_name` (and any lookup `name_pin`) alive across reservation.
    let pending = handle::PendingHandle::reserve_typed(
        &pending_name,
        granted,
        Attributes {
            inherit: oa.attributes() & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(link_handle)?;
    pending_name.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// [`NtDuplicateObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwduplicateobject).
///
/// Core handle duplication shared by `NtDuplicateObject` and `ObDuplicateObject`.
///
/// # Safety
/// `src_proc` is a live `EPROCESS`; `dst_proc` is null or a live `EPROCESS`.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn duplicate_object_in(
    src_proc: *mut crate::process::process::Process,
    source_handle: Handle,
    dst_proc: *mut crate::process::process::Process,
    target_handle: Option<UserOut<'_, Handle>>,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
    rq: &Requestor<'_>,
) -> Result<(NtSuccess, Option<Handle>), nk_ntabi::status::NtError> {
    const DUPLICATE_CLOSE_SOURCE: u32 = 0x1;
    const DUPLICATE_SAME_ACCESS: u32 = 0x2;
    const DUPLICATE_SAME_ATTRIBUTES: u32 = 0x4;

    // SAFETY: `src_proc` is a live `EPROCESS`.
    let (obj, info) =
        unsafe { handle::reference_in(src_proc, source_handle.as_u64(), None, 0, rq) }?;

    let close_source = (options & DUPLICATE_CLOSE_SOURCE) != 0;
    if dst_proc.is_null() {
        if close_source {
            // SAFETY: `src_proc` is a live `EPROCESS`.
            let st = unsafe { handle::close_in(src_proc, source_handle.as_u64(), rq) };
            return NtSuccess::from_status(st).map(|s| (s, None));
        }
        return Ok((NtSuccess::SUCCESS, None));
    }

    let ty = obj.object_type();
    let access = if (options & DUPLICATE_SAME_ACCESS) != 0 {
        info.granted
    } else if !rq.is_user() {
        if desired_access == nk_security::access::MAXIMUM_ALLOWED {
            info.granted
        } else {
            ty.map_generic(desired_access)
        }
    } else {
        // Check whether the object has an attached security descriptor and
        // evaluate `requested` against it via `SeAccessCheck`. File handles
        // Evaluate `SeAccessCheck` through the unified `ob::check_access`
        // choke point so open and duplicate paths share identical SD
        // semantics; `FILE_TYPE` handles still cannot expand
        // access via `NtDuplicateObject`.
        let check_object_sd = |requested: u32| -> Result<u32, NTSTATUS> {
            if core::ptr::eq(ty, &raw const object::FILE_TYPE) {
                return Err(STATUS_ACCESS_DENIED);
            }
            // Fail closed on access expansion if the object carries no security
            // descriptor: `se::access::check_access` grants `GenericAll`
            // for a null SD, which must not allow expanding a restricted handle.
            let _sd_ref = obj.security_descriptor().ok_or(STATUS_ACCESS_DENIED)?;
            drop(_sd_ref);
            obj.check_access(requested, rq.mode(), false)
        };
        if desired_access == nk_security::access::MAXIMUM_ALLOWED {
            match check_object_sd(nk_security::access::MAXIMUM_ALLOWED) {
                Ok(sd_max) => info.granted | sd_max,
                Err(_) => info.granted,
            }
        } else {
            let mapped = ty.map_generic(desired_access);
            let extra = mapped & !info.granted;
            if extra != 0 {
                let granted_extra = check_object_sd(extra)?;
                if (granted_extra & extra) != extra {
                    return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
                }
            }
            mapped
        }
    };
    let attrs = if (options & DUPLICATE_SAME_ATTRIBUTES) != 0 {
        info.attributes
    } else {
        Attributes {
            inherit: (handle_attributes & OBJ_INHERIT) != 0,
            protect_from_close: false,
        }
    };
    let kernel_handle = !rq.is_user()
        && ((handle_attributes & OBJ_KERNEL_HANDLE) != 0
            || dst_proc == crate::process::process::system());
    let dst_target = if kernel_handle || dst_proc == crate::process::process::system() {
        None
    } else {
        // SAFETY: `dst_proc` is a live non-null `EPROCESS` per caller contract.
        Some(unsafe { ObRef::<crate::process::process::Process>::new_typed(dst_proc) })
    };
    let pending = handle::PendingHandle::reserve_in_process(
        dst_target.as_ref(),
        &obj,
        access,
        attrs,
        kernel_handle,
        2, /* ObDuplicateHandle */
    )?;
    let published = match target_handle {
        Some(out) => {
            pending.publish_to_opt(out)?;
            None
        }
        None => Some(pending.publish()?),
    };
    if close_source {
        // SAFETY: `src_proc` is a live `EPROCESS`.
        let _ = unsafe { handle::close_in(src_proc, source_handle.as_u64(), rq) };
    }
    Ok((NtSuccess::SUCCESS, published))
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
    let src_proc = handle::lookup::<
        crate::process::process::Process,
        crate::process::process::ProcessDupHandle,
    >(source_process_handle, rq)?;
    let dst_proc = if target_process_handle.is_null() {
        None
    } else {
        Some(
            handle::lookup::<
                crate::process::process::Process,
                crate::process::process::ProcessDupHandle,
            >(target_process_handle, rq)?
            .into_inner(),
        )
    };
    // SAFETY: `src_proc` and `dst_proc` are pinned by `ObRef` for this call.
    unsafe {
        duplicate_object_in(
            src_proc.as_ptr(),
            source_handle,
            dst_proc
                .as_ref()
                .map_or(core::ptr::null_mut(), object::ObRef::as_ptr),
            Some(target_handle),
            desired_access,
            handle_attributes,
            options,
            rq,
        )
    }
    .map(|(st, _)| st)
}

/// What `NtQueryObject` says of the type `ty`. NK keeps no count of a
/// type's objects and handles, so those are zero.
fn type_information(ty: &'static object::ObjectType) -> nk_object::query::TypeInformation<'static> {
    let made = ty.initializer();
    nk_object::query::TypeInformation {
        name: ty.name(),
        objects: 0,
        handles: 0,
        most_objects: 0,
        most_handles: 0,
        invalid_attributes: made.InvalidAttributes,
        generic_mapping: [
            made.GenericMapping.GenericRead,
            made.GenericMapping.GenericWrite,
            made.GenericMapping.GenericExecute,
            made.GenericMapping.GenericAll,
        ],
        valid_access: made.ValidAccessMask,
        security_required: made.ObjectTypeFlags & nk_ntabi::ob::OB_TYPE_SECURITY_REQUIRED != 0,
        maintain_handle_count: made.ObjectTypeFlags & nk_ntabi::ob::OB_TYPE_MAINTAIN_HANDLE_COUNT
            != 0,
        index: ty.index(),
        pool_type: made.PoolType.cast_unsigned(),
        paged_pool_charge: made.DefaultPagedPoolCharge,
        non_paged_pool_charge: made.DefaultNonPagedPoolCharge,
    }
}

/// The status for a structure `nk_object::query` would not write. A
/// buffer whose address leaves no room for the structure below the end
/// of the address space is one that cannot be addressed: Windows refuses
/// a user-mode caller's with `STATUS_ACCESS_VIOLATION` when it probes it.
fn refused(why: nk_object::query::Refused) -> NTSTATUS {
    match why {
        nk_object::query::Refused::NameTooLong => STATUS_NAME_TOO_LONG,
        nk_object::query::Refused::Address => STATUS_ACCESS_VIOLATION,
    }
}

/// `ObjectTypesInformation`: every type there is. A buffer too short for
/// all of them is given the count and the types that fit whole, and is
/// told how much all of them take; one too short for the count is told
/// to bring eight bytes, as Windows tells it.
fn query_types(
    mut information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let mut all = alloc::vec::Vec::new();
    for ty in object::types() {
        all.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        all.push(type_information(ty));
    }
    let length = length as usize;
    if length < size_of::<u32>() {
        return_length.write_opt(nk_object::query::TYPES_HEADER)?;
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let mut out = crate::rt::try_zeroed_bytes(nk_object::query::types_size(&all))?;
    nk_object::query::write_types(&mut out, &all, information.addr() as u64).map_err(refused)?;
    let needed = u32::try_from(out.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    if length < out.len() {
        let fits = nk_object::query::types_prefix(&all, length);
        information.copy_from_slice(&out[..fits])?;
        return_length.write_opt(needed)?;
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    information.copy_from_slice(&out)?;
    return_length.write_opt(needed)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtQueryObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryobject):
/// what a handle is, and the name and type of what it names. Each
/// length rule, status and field is what Windows 10 19045 was measured
/// to answer (`ob.query-object`): the handle is looked up before the
/// class is judged, except that the list of every type is asked of no
/// object and takes any handle value; the basic information is given to
/// a buffer of exactly its size; the others say how much they need.
///
/// What is not Windows': a type's counts of objects and handles are zero,
/// its index is NK's own, and an object's charges are its type's default
/// ones whoever made it.
pub(crate) fn query_object(
    rq: &Requestor<'_>,
    object_handle: Handle,
    class: u32,
    mut information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    use nk_object::query;
    const OBJECT_BASIC_INFORMATION: u32 = 0;
    const OBJECT_NAME_INFORMATION: u32 = 1;
    const OBJECT_TYPE_INFORMATION: u32 = 2;
    const OBJECT_TYPES_INFORMATION: u32 = 3;
    const OBJECT_HANDLE_FLAG_INFORMATION: u32 = 4;
    const READ_CONTROL: u32 = 0x0002_0000;
    if class == OBJECT_TYPES_INFORMATION {
        return query_types(information, length, return_length);
    }
    let (held, info) = handle::reference_for(object_handle.as_u64(), None, 0, rq)?;
    let ty = held.object_type();
    match class {
        OBJECT_BASIC_INFORMATION => {
            if length != query::Basic::SIZE {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let size = |bytes: usize| u32::try_from(bytes).unwrap_or(u32::MAX);
            let made = ty.initializer();
            let flags = held.flags();
            let name = if held.has_name() {
                held.query_name()
            } else {
                None
            };
            let descriptor = if info.granted & READ_CONTROL != 0 {
                held.security_descriptor()
            } else {
                None
            };
            let creation_time = if held.is(&object::SYMBOLIC_LINK_TYPE) {
                let link = held.cast::<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK>();
                // SAFETY: a symbolic link's body begins with its
                // `OBJECT_SYMBOLIC_LINK`, whose creation time is written
                // once, before the link has a name or a handle.
                unsafe { (*link).CreationTime }
            } else {
                0
            };
            let mut attributes = 0;
            for (set, attribute) in [
                (
                    info.attributes.protect_from_close,
                    query::ATTRIBUTE_PROTECT_CLOSE,
                ),
                (info.attributes.inherit, query::ATTRIBUTE_INHERIT),
                (
                    flags & nk_ntabi::ob::OB_FLAG_PERMANENT_OBJECT != 0,
                    query::ATTRIBUTE_PERMANENT,
                ),
                (
                    flags & nk_ntabi::ob::OB_FLAG_EXCLUSIVE_OBJECT != 0,
                    query::ATTRIBUTE_EXCLUSIVE,
                ),
            ] {
                if set {
                    attributes |= attribute;
                }
            }
            let basic = query::Basic {
                attributes,
                granted_access: info.granted,
                handle_count: u32::try_from(held.handle_count().max(0)).unwrap_or(u32::MAX),
                pointer_count: u32::try_from(held.pointer_count().max(0)).unwrap_or(u32::MAX),
                paged_pool_charge: made.DefaultPagedPoolCharge,
                non_paged_pool_charge: made.DefaultNonPagedPoolCharge,
                name_info_size: name.map_or(0, |name| size(query::name_size(Some(name.len() * 2)))),
                type_info_size: size(type_information(ty).plain_size()),
                security_descriptor_size: descriptor.map_or(0, |sd| size(sd.bytes().len())),
                creation_time,
            };
            information.copy_from_slice(&basic.bytes())?;
            return_length.write_opt(query::Basic::SIZE)?;
            Ok(NtSuccess::SUCCESS)
        }
        OBJECT_NAME_INFORMATION => {
            let name = super::query_name_for_info(&held)?;
            let size = query::name_size(name.as_ref().map(|name| name.len() * 2));
            let mut out = crate::rt::try_zeroed_bytes(size)?;
            let written = query::write_name(&mut out, name.as_deref(), information.addr() as u64);
            if written == Err(query::Refused::NameTooLong) {
                return Err(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG));
            }
            let needed = u32::try_from(size).map_err(|_| STATUS_NAME_TOO_LONG)?;
            return_length.write_opt(needed)?;
            let hdr_size = query::STRING_HEADER;
            // `IopQueryName` returns `STATUS_BUFFER_OVERFLOW` when the
            // caller's buffer fits `OBJECT_NAME_INFORMATION` but is too
            // small for the full device + file path.
            let truncated =
                length < needed && held.is(&object::FILE_TYPE) && (length as usize) >= hdr_size;
            if length < needed && !truncated {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            // From here on the buffer is written to, so its address must
            // be one the answer can be at.
            written.map_err(refused)?;
            if truncated {
                let avail = ((length as usize) - hdr_size) & !1usize;
                let avail_u16 = u16::try_from(avail).map_err(|_| STATUS_NAME_TOO_LONG)?;
                let str_va = information
                    .addr()
                    .checked_add(hdr_size)
                    .ok_or(STATUS_ACCESS_VIOLATION)?;
                write_unicode_header(&mut out[..hdr_size], avail_u16, avail_u16, str_va);
                information.copy_from_slice(&out[..hdr_size + avail])?;
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW));
            }
            information.copy_from_slice(&out)?;
            Ok(NtSuccess::SUCCESS)
        }
        OBJECT_TYPE_INFORMATION => {
            let described = type_information(ty);
            let needed = described.size();
            return_length.write_opt(u32::try_from(needed).map_err(|_| STATUS_NAME_TOO_LONG)?)?;
            if (length as usize) < needed {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let mut out = crate::rt::try_zeroed_bytes(needed)?;
            described
                .write(&mut out, 0, information.addr() as u64)
                .map_err(refused)?;
            information.copy_from_slice(&out)?;
            Ok(NtSuccess::SUCCESS)
        }
        OBJECT_HANDLE_FLAG_INFORMATION => {
            // `OBJECT_HANDLE_FLAG_INFORMATION`: `{ Inherit: u8, ProtectFromClose: u8 }` (2 bytes).
            let buf = [
                u8::from(info.attributes.inherit),
                u8::from(info.attributes.protect_from_close),
            ];
            return_length.write_opt(2u32)?;
            if length < 2 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            information.copy_from_slice(&buf)?;
            Ok(NtSuccess::SUCCESS)
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// [`ObIsDosDeviceLocallyMapped`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obisdosdevicelocallymapped):
/// report whether drive index `index` (`1..=26`, `'A'..='Z'`) is mapped in the
/// caller's local (per-LUID) DOS device map rather than `\GLOBAL??`.
///
/// NK currently uses a single global `\??` -> `\GLOBAL??` DOS device map, so
/// valid drive indices honestly report `FALSE` (`0`).
///
/// # Safety
/// `is_locally_mapped` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ObIsDosDeviceLocallyMapped(
    index: u32,
    is_locally_mapped: *mut u8,
) -> NTSTATUS {
    if is_locally_mapped.is_null() || index == 0 || index > 26 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    unsafe { is_locally_mapped.write_unaligned(0) };
    STATUS_SUCCESS
}

/// `NtAllocateReserveObject`: allocate a `UserApcReserve` (0) or
/// `IoCompletionReserve` (1) object and return a handle to it (`ARCH-C4`).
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
    let attrs_bits = oa.as_ref().map_or(0, |o| o.attributes());
    let Some(body) = object::create(&object::RESERVE_OBJECT_TYPE, 16) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    // SAFETY: newly created 16-byte reserve object body.
    unsafe { body.cast::<u32>().write_unaligned(reserve_type) };
    // SAFETY: `body` carries the creator's reference.
    let held = unsafe { object::ObRef::adopt(body) };
    let handle_attrs = Attributes {
        inherit: (attrs_bits & OBJ_INHERIT) != 0,
        protect_from_close: false,
    };
    let kernel_handle = handle::is_kernel_handle_open(rq, attrs_bits);
    let pending =
        handle::PendingHandle::reserve_untyped(&held, 0x001F_0003, handle_attrs, kernel_handle)?;
    pending.publish_to(memory_reserve_handle)?;
    Ok(NtSuccess::SUCCESS)
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;
    use crate::syscall::zw::{ZwCreateDirectoryObject, ZwMakeTemporaryObject};

    use nk_ntabi::io::UNICODE_STRING;

    /// `ZwCreateDirectoryObject` for `name` (none if empty), relative to
    /// `root`, with `flags`: the status and the handle written.
    fn create(name: &str, root: u64, flags: u32) -> (NTSTATUS, u64) {
        let mut text: alloc::vec::Vec<u16> = name.encode_utf16().collect();
        let byte_len = u16::try_from(text.len() * 2).expect("test object name fits in u16");
        let string = UNICODE_STRING {
            Length: byte_len,
            MaximumLength: byte_len,
            Buffer: text.as_mut_ptr(),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>())
                .expect("OBJECT_ATTRIBUTES size fits in u32"),
            RootDirectory: root as *mut c_void,
            ObjectName: if name.is_empty() {
                core::ptr::null()
            } else {
                &raw const string
            },
            Attributes: flags,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut handle = Handle::from_usize(0x5A5A);
        // SAFETY: locals that outlive the call.
        let status =
            unsafe { ZwCreateDirectoryObject(&raw mut handle, 0xF000F, &raw const attributes) };
        (status, handle.as_u64())
    }

    /// Whether `path` leads to something.
    fn there(path: &str) -> Result<(), NTSTATUS> {
        let path: alloc::vec::Vec<u16> = path.encode_utf16().collect();
        super::super::lookup(None, &path)?;
        Ok(())
    }

    /// Directories made and unmade by handle, as `disk.sys` makes
    /// `\Device\HarddiskN`: permanent and temporary names, what is in a
    /// directory, and what is refused. Returns the directories asked for.
    pub(crate) fn directory_test() -> Result<u32, &'static str> {
        use crate::memory::pool;
        const KERNEL: u32 = 0x240;
        const PERMANENT: u32 = KERNEL | OBJ_PERMANENT;
        const DISK: &str = "\\Device\\NkHarddisk7";
        let before = (super::super::count(), pool::usage().blocks, handle::count());
        let close = |handle: u64| handle::close(handle);

        // A temporary directory: its name goes with its last handle.
        let mut local = 1u8;
        // SAFETY: local stack boolean.
        let dos_bad = unsafe { ObIsDosDeviceLocallyMapped(0, &raw mut local) };
        // SAFETY: local stack boolean.
        let dos_bad2 = unsafe { ObIsDosDeviceLocallyMapped(27, &raw mut local) };
        // SAFETY: local stack boolean.
        let dos_ok = unsafe { ObIsDosDeviceLocallyMapped(3, &raw mut local) };
        if dos_bad != STATUS_INVALID_PARAMETER
            || dos_bad2 != STATUS_INVALID_PARAMETER
            || dos_ok != STATUS_SUCCESS
            || local != 0
        {
            return Err(
                "ObIsDosDeviceLocallyMapped did not validate index or report global mapping",
            );
        }
        let (status, temporary) = create("\\Device\\NkTemporary", 0, KERNEL);
        if status != STATUS_SUCCESS || there("\\Device\\NkTemporary").is_err() {
            return Err("a directory was not made by name");
        }
        close(temporary);
        if there("\\Device\\NkTemporary") != Err(STATUS_OBJECT_NAME_NOT_FOUND) {
            return Err("a temporary directory kept its name after its last handle closed");
        }

        // A permanent one, as disk.sys asks: it outlives its handle.
        let (status, disk) = create(DISK, 0, PERMANENT);
        if status != STATUS_SUCCESS || nk_ntabi::ob::handle_index(disk, false).is_some() {
            return Err("a permanent directory was not made, or its handle is no kernel handle");
        }
        close(disk);
        if there(DISK).is_err() {
            return Err("a permanent directory lost its name with its handle");
        }
        let verdict = (|| {
            // The name is taken; OBJ_OPENIF opens what has it.
            let taken = [
                create(DISK, 0, PERMANENT),
                create("\\DEVICE\\nkharddisk7", 0, KERNEL),
            ];
            if taken != [(STATUS_OBJECT_NAME_COLLISION, 0); 2] {
                return Err("a directory's name was given out again, or a handle written");
            }
            let (status, disk) = create(DISK, 0, KERNEL | OBJ_OPENIF);
            if status != STATUS_OBJECT_NAME_EXISTS {
                return Err("OBJ_OPENIF did not open the directory that has the name");
            }
            // Below it, by path and relative to its handle; a device-like
            // object in it, as `\Device\HarddiskN\DR0` is.
            let (status, part) = create("Partitions", disk, KERNEL);
            let wide: alloc::vec::Vec<u16> = "\\Device\\NkHarddisk7\\DR0".encode_utf16().collect();
            let Some(event) = object::create_named(
                &object::EVENT_TYPE,
                size_of::<nk_ntabi::ke::KEVENT>(),
                super::super::leaf(&wide),
            ) else {
                close(disk);
                close(part);
                return Err("no memory");
            };
            // SAFETY: a named object this test holds until it has taken
            // the name away again.
            let inserted = unsafe { super::super::insert(&wide, event) };
            let found = (
                there("\\Device\\NkHarddisk7\\Partitions"),
                there("\\Device\\NkHarddisk7\\DR0"),
            );
            // SAFETY: `event` is a live object body created above.
            let info = unsafe { object::name_info(event) };
            // SAFETY: `info` is the valid `OBJECT_HEADER_NAME_INFO` of `event`.
            let in_disk = unsafe {
                (*info)
                    .Directory
                    .load(core::sync::atomic::Ordering::Acquire)
                    .cast::<u8>()
            };
            // The handle keeps the directory once the reference goes.
            let disk_body = handle::reference(disk, None)
                .ok()
                .and_then(|held| held.downcast::<object::DirectoryBody>().ok())
                .map_or(core::ptr::null_mut(), |held| held.as_ptr().cast());
            // SAFETY: the running thread, an object nothing is below.
            let thread = unsafe {
                handle::open(
                    crate::kcore::thread::CurrentThread::current().ptr().cast(),
                    0,
                )
            }
            .unwrap_or(0);
            let refused = [
                create("\\Device\\NkHarddisk7\\DR0\\x", 0, KERNEL).0,
                create("\\Device\\NkHarddisk7\\DR0", 0, KERNEL | OBJ_OPENIF).0,
                create("\\NkNoDirectory\\x", 0, KERNEL).0,
                create("x", thread, KERNEL).0,
                create(DISK, 0, KERNEL | OBJ_OPENLINK).0,
                create(DISK, 0, KERNEL | OBJ_EXCLUSIVE).0,
                create(DISK, 0, 0x8000).0,
                create("NkRelative", 0, KERNEL).0,
            ];
            close(thread);
            close(part);
            // Made temporary with a handle open: the name stays until the
            // handle closes, and then goes though the directory is not
            // empty. What is in it is still in it, and it is still there.
            let temporary = ZwMakeTemporaryObject(Handle::from_u64(disk));
            let still = there(DISK);
            close(disk);
            let gone = (there(DISK), there("\\Device\\NkHarddisk7\\DR0"));
            // SAFETY: `event` is still alive until dereferenced below.
            let info = unsafe { object::name_info(event) };
            // SAFETY: `info` is the valid `OBJECT_HEADER_NAME_INFO` of `event`.
            let after = unsafe {
                (*info)
                    .Directory
                    .load(core::sync::atomic::Ordering::Acquire)
                    .cast::<u8>()
            };
            // SAFETY: `info` is the valid `OBJECT_HEADER_NAME_INFO` of `event`.
            let name_left = unsafe { (*info).Name.Length };
            // The name is free again while the old directory lives on.
            let (again_status, again) = create(DISK, 0, KERNEL);
            close(again);
            // SAFETY: `event` is still alive and named in the namespace.
            unsafe { super::super::remove(event) };
            // SAFETY: releases the reference acquired when `event` was created above.
            unsafe { object::dereference(event) };
            if status != STATUS_SUCCESS || inserted != STATUS_SUCCESS || found != (Ok(()), Ok(())) {
                return Err("a directory made at run time does not hold directories and objects");
            }
            if in_disk.is_null() || in_disk != disk_body {
                return Err("an object in a directory made at run time does not say so");
            }
            if refused
                != [
                    STATUS_OBJECT_TYPE_MISMATCH,
                    STATUS_OBJECT_TYPE_MISMATCH,
                    STATUS_OBJECT_PATH_NOT_FOUND,
                    STATUS_INVALID_HANDLE,
                    STATUS_INVALID_PARAMETER,
                    STATUS_NOT_IMPLEMENTED,
                    STATUS_INVALID_PARAMETER,
                    STATUS_OBJECT_PATH_SYNTAX_BAD,
                ]
            {
                return Err("a directory that cannot be made was not refused with its own status");
            }
            if temporary != STATUS_SUCCESS || still.is_err() {
                return Err("a directory made temporary lost its name while a handle was open");
            }
            if gone
                != (
                    Err(STATUS_OBJECT_NAME_NOT_FOUND),
                    Err(STATUS_OBJECT_PATH_NOT_FOUND),
                )
            {
                return Err(
                    "a directory made temporary kept its name after its last handle closed",
                );
            }
            if after != in_disk || name_left == 0 {
                return Err("an object left its directory when the directory lost its name");
            }
            if again_status != STATUS_SUCCESS {
                return Err("the name of a directory that lost it could not be used again");
            }
            Ok(())
        })();
        if verdict.is_err() {
            // Whatever is left of the permanent directory.
            let (status, disk) = create(DISK, 0, KERNEL | OBJ_OPENIF);
            if nt_success(status) {
                ZwMakeTemporaryObject(Handle::from_u64(disk));
                close(disk);
            }
        }
        verdict?;

        // Without a name: reached by handle alone, and gone with it.
        let (status, unnamed) = create("", 0, PERMANENT);
        let (below_status, below) = create("Below", unnamed, KERNEL);
        let (again_status, again) = create("below", unnamed, KERNEL | OBJ_OPENIF);
        let made_temporary = ZwMakeTemporaryObject(Handle::from_u64(unnamed));
        let no_handle = ZwMakeTemporaryObject(Handle::from_usize(0x7FFC));
        for handle in [again, below, unnamed] {
            close(handle);
        }
        if status != STATUS_SUCCESS
            || below_status != STATUS_SUCCESS
            || again_status != STATUS_OBJECT_NAME_EXISTS
        {
            return Err("a directory without a name does not hold a directory");
        }
        if made_temporary != STATUS_SUCCESS || no_handle != STATUS_INVALID_HANDLE {
            return Err(
                "ZwMakeTemporaryObject did not answer for an unnamed directory or no handle",
            );
        }
        let mut handle = Handle::NULL;
        // SAFETY: no attributes at all, and a local for the handle.
        let status =
            unsafe { ZwCreateDirectoryObject(&raw mut handle, 0xF000F, core::ptr::null()) };
        close(handle.as_u64());
        if status != STATUS_SUCCESS {
            return Err("a directory was not made without object attributes");
        }
        if (super::super::count(), pool::usage().blocks, handle::count()) != before {
            return Err("directories, memory or handles were left behind");
        }
        Ok(17)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
