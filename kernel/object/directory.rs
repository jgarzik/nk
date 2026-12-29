//! Directory objects by handle: `ZwCreateDirectoryObject`,
//! `ZwMakeTemporaryObject`. The directories themselves are the
//! namespace's (`ob`).

#![allow(non_snake_case)]

use super::handle::{self, OBJ_KERNEL_HANDLE};
use super::object::{self, ObRef};
pub(super) use crate::syscall::capture::{CapturedObjectAttributes, Requestor};
#[cfg(feature = "selftest")]
use core::ffi::c_void;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::*;
use nk_object::handles::Attributes;

use nk_ntabi::ob::{OBJ_EXCLUSIVE, OBJ_INHERIT, OBJ_OPENIF};
/// Object attributes (`wdm.h`).
#[cfg(feature = "selftest")]
use nk_ntabi::ob::{OBJ_OPENLINK, OBJ_PERMANENT};

/// Whether the object `body` is of the type `ty`.
///
/// # Safety
/// The caller holds a reference to `body`.
#[allow(dead_code)]
pub(super) unsafe fn is(body: *mut u8, ty: &'static object::ObjectType) -> bool {
    // SAFETY: per the contract.
    core::ptr::eq(unsafe { object::type_of(body) }, ty)
}

/// Core of `NtCreateDirectoryObject` / `NtCreateDirectoryObjectEx` on
/// already-captured object attributes. A new directory's shadow is `shadow`;
/// one that `OBJ_OPENIF` finds keeps its own. `publish_or_clear` is invoked
/// at most once: `Some(pending)` to publish the reserved handle, or `None` to write
/// `Handle::NULL` to the caller's out-slot on post-validation failure.
pub(super) fn create_directory_object_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    shadow: Option<&ObRef<object::DirectoryBody>>,
    publish_or_clear: impl FnOnce(Option<handle::PendingHandle>) -> Result<(), NtError>,
) -> NtResult {
    let (root, name, attributes) = match oa.as_ref() {
        Some(oa) => {
            oa.validate_for(&object::DIRECTORY_TYPE)?;
            (oa.root(), oa.name().unwrap_or(&[]), oa.attributes())
        }
        None => (core::ptr::null_mut(), &[][..], 0),
    };
    rq.check_desired_access(desired_access)?;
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
                    publish_or_clear(None).ok();
                    return Err(status);
                }
            };
            let made = super::create_directory_with_sd_ref(
                start.as_ref(),
                name,
                attributes,
                sd_bytes.as_deref(),
                shadow,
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
                            alloc::string::String::from_utf16_lossy(name),
                            status.as_raw().cast_unsigned()
                        );
                    }
                    publish_or_clear(None).ok();
                    return Err(status);
                }
            };
            let granted = if existed {
                match super::check_access_typed(&held, desired_access, attributes, rq) {
                    Ok(g) => g,
                    Err(status) => {
                        publish_or_clear(None).ok();
                        return Err(status);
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
                name,
                attributes,
                desired_access,
                rq,
            ) {
                Ok((held, granted)) => (held, true, granted),
                Err(e)
                    if e == nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)
                        || e == nk_ntabi::nt_err!(STATUS_OBJECT_PATH_NOT_FOUND) =>
                {
                    publish_or_clear(None).ok();
                    return Err(sd_err);
                }
                Err(status) => {
                    publish_or_clear(None).ok();
                    return Err(status);
                }
            }
        }
        Err(status) => {
            publish_or_clear(None).ok();
            return Err(status);
        }
    };
    // Keep `held` (and any lookup `name_pin`) alive across reservation.
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        granted,
        Attributes::inheritable(attributes & OBJ_INHERIT != 0),
        handle::is_kernel_handle_open(rq, attributes),
    );
    match pending {
        Ok(pending) => {
            if let Err(status) = publish_or_clear(Some(pending)) {
                if !existed && !name.is_empty() {
                    // No handle was ever published: undo the namespace entry
                    // (including `OBJ_PERMANENT`).
                    super::make_temporary_ref(&held);
                }
                return Err(status);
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
            publish_or_clear(None).ok();
            Err(status)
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

/// Core of `NtSetInformationObject` for `ObjectHandleFlagInformation`.
pub(super) fn set_handle_flag_information(
    rq: &Requestor<'_>,
    handle: Handle,
    inherit: bool,
    protect_from_close: bool,
) -> NtResult {
    let st = handle::set_attributes(
        handle.as_u64(),
        Attributes {
            inherit,
            protect_from_close,
            audit_on_close: false,
        },
        rq,
    );
    if st == STATUS_INVALID_HANDLE {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    NtSuccess::from_status(st)
}

/// Core of `NtSetInformationObject` for `ObjectSessionInformation` (5) /
/// `ObjectSessionObjectInformation` (6).
pub(super) fn set_session_information(
    rq: &Requestor<'_>,
    handle: Handle,
    is_session_object: bool,
) -> NtResult {
    let tcb = nk_ntabi::se::LUID {
        LowPart: u32::try_from(nk_security::token::SE_TCB_PRIVILEGE).unwrap_or(u32::MAX),
        HighPart: 0,
    };
    if !crate::security::access::single_privilege_check(tcb, rq.mode()) {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    let dir = handle::lookup::<object::DirectoryBody, handle::NoAccess>(handle, rq)?;
    let sid = crate::process::process::current_session_id();
    dir.set_session(sid, is_session_object)?;
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtOpenDirectoryObject` on already-captured object attributes.
pub(super) fn open_directory_object_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: CapturedObjectAttributes,
) -> Result<handle::PendingHandle, NtError> {
    oa.validate_for(&object::DIRECTORY_TYPE)?;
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
                    st.as_raw().cast_unsigned()
                );
            }
            return Err(st);
        }
    };
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &found,
        granted,
        Attributes::inheritable((oa_attrs & OBJ_INHERIT) != 0),
        kernel_handle,
    )?;
    Ok(pending)
}

/// Core of `NtOpenSymbolicLinkObject` on already-captured object attributes.
pub(super) fn open_symbolic_link_object_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: CapturedObjectAttributes,
) -> Result<handle::PendingHandle, NtError> {
    oa.validate_for(&object::SYMBOLIC_LINK_TYPE)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    if name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    }
    // `open_by_name_with_state` automatically stops at the final link when
    // `expected_type == Some(&SYMBOLIC_LINK_TYPE)`.
    let (found, granted) = match super::open_by_name_typed::<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK>(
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
                    "ob-miss: pid={} NtOpenSymbolicLinkObject(\"{}\") -> {:#x}",
                    crate::process::process::current_pid(),
                    alloc::string::String::from_utf16_lossy(&name),
                    st.as_raw().cast_unsigned()
                );
            }
            return Err(st);
        }
    };
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &found,
        granted,
        Attributes::inheritable((oa_attrs & OBJ_INHERIT) != 0),
        kernel_handle,
    )?;
    Ok(pending)
}

/// Core of `NtQuerySymbolicLinkObject`: look up the symbolic link and return
/// a copy of its target UTF-16 string and its stored `MaximumLength`.
pub(super) fn query_symbolic_link_target(
    rq: &Requestor<'_>,
    link_handle: Handle,
) -> Result<(alloc::vec::Vec<u16>, u16), NtError> {
    let held = handle::lookup::<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK, object::SymbolicLinkQuery>(
        link_handle,
        rq,
    )?;
    let sl = held.as_ptr();
    let link_target_ptr = sl
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::ob::OBJECT_SYMBOLIC_LINK,
            LinkTarget
        ))
        .cast::<UNICODE_STRING>();
    // SAFETY: `held` is a live `OBJECT_SYMBOLIC_LINK` whose `LinkTarget` is initialized.
    let max_len = unsafe { (*link_target_ptr).MaximumLength };
    // SAFETY: `held` is a live `OBJECT_SYMBOLIC_LINK` whose `LinkTarget` is initialized.
    let target = unsafe { crate::rtl::copy_unicode(link_target_ptr) };
    Ok((target, max_len))
}

/// Serializes reads/writes of `OBJECT_SYMBOLIC_LINK.AccessMask` and `Flags`
/// between `NtSetInformationSymbolicLink` and namespace traversal.
static SYMLINK_INFO_LOCK: crate::kcore::SpinLock<()> =
    crate::kcore::SpinLock::new(crate::kcore::Rank::TableLeaf, ());

/// Read the `SymbolicLinkAccessMask` configured on `link_body` (0 when unset).
///
/// # Safety
/// `link_body` is a live `OBJECT_SYMBOLIC_LINK`.
pub(super) unsafe fn symlink_access_mask(link_body: *mut u8) -> u32 {
    let _guard = SYMLINK_INFO_LOCK.lock();
    let mask_ptr = link_body
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::ob::OBJECT_SYMBOLIC_LINK,
            AccessMask
        ))
        .cast::<u32>();
    // SAFETY: `link_body` is a live `OBJECT_SYMBOLIC_LINK` and reads/writes are serialized by `SYMLINK_INFO_LOCK`.
    unsafe { mask_ptr.read_unaligned() }
}

/// Core of `NtSetInformationSymbolicLink`: requires `SYMBOLIC_LINK_SET` (`0x2`)
/// on `link_handle` and `SeTcbPrivilege` (matching Windows 10).
///
/// - Class 2 (`SymbolicLinkAccessMask`): stores the access-mask cap enforced
///   when opens traverse this link.
/// - Class 1 (`SymbolicLinkGlobalInformation`): accepted with any value, as on
///   Windows, where no way of following a link was seen to differ by it, and
///   there is no telling from outside what it was set to.
pub(super) fn set_information_symbolic_link_core(
    rq: &Requestor<'_>,
    link_handle: Handle,
    link_information_class: u32,
    value: u32,
) -> NtResult {
    const SYMBOLIC_LINK_GLOBAL_INFORMATION: u32 = 1;
    const SYMBOLIC_LINK_ACCESS_MASK: u32 = 2;
    let held = handle::lookup::<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK, object::SymbolicLinkSet>(
        link_handle,
        rq,
    )?;
    rq.require_privilege(nk_security::token::SE_TCB_PRIVILEGE)?;
    let sl = held.as_ptr();
    match link_information_class {
        SYMBOLIC_LINK_GLOBAL_INFORMATION => Ok(NtSuccess::SUCCESS),
        SYMBOLIC_LINK_ACCESS_MASK => {
            let _guard = SYMLINK_INFO_LOCK.lock();
            let mask_ptr = sl
                .wrapping_byte_add(core::mem::offset_of!(
                    nk_ntabi::ob::OBJECT_SYMBOLIC_LINK,
                    AccessMask
                ))
                .cast::<u32>();
            // SAFETY: `held` is a live `OBJECT_SYMBOLIC_LINK` and writes are serialized by `SYMLINK_INFO_LOCK`.
            unsafe { mask_ptr.write_unaligned(value) };
            Ok(NtSuccess::SUCCESS)
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `OBJECT_DIRECTORY_INFORMATION` (`ntifs.h`, 32 bytes on 64-bit Windows).
#[repr(C)]
#[derive(Clone, Copy)]
struct ObjectDirectoryInformation {
    name: nk_ntabi::io::UNICODE_STRING,
    type_name: nk_ntabi::io::UNICODE_STRING,
}

/// Output of [`build_directory_page`] for `NtQueryDirectoryObject`.
pub(super) struct DirectoryPageOut {
    pub(super) bytes: alloc::vec::Vec<u8>,
    pub(super) next_ctx: u32,
    pub(super) total_u32: u32,
    pub(super) has_more: bool,
}

/// Error from [`build_directory_page`] carrying optional `return_length` hints.
pub(super) enum DirectoryPageErr {
    NoMoreEntries,
    BufferTooSmall(Option<u32>),
    Status(NtError),
}

/// Look up a directory object handle for querying.
pub(super) fn lookup_directory_for_query(
    rq: &Requestor<'_>,
    directory_handle: Handle,
) -> Result<ObRef<object::DirectoryBody>, NtError> {
    Ok(
        handle::lookup::<object::DirectoryBody, object::DirectoryQuery>(directory_handle, rq)?
            .into_inner(),
    )
}

/// Serialize one page of `OBJECT_DIRECTORY_INFORMATION` entries starting at
/// `start_idx` for a caller buffer located at `base_va` of length `length`.
pub(super) fn build_directory_page(
    dir: &ObRef<object::DirectoryBody>,
    start_idx: usize,
    base_va: usize,
    length: u32,
    return_single_entry: bool,
) -> Result<DirectoryPageOut, DirectoryPageErr> {
    let rec_size = size_of::<ObjectDirectoryInformation>();
    let avail = length as usize;
    let page =
        match super::list_directory_page(dir, start_idx, rec_size, avail, return_single_entry) {
            Ok(page) => page,
            Err(e) if e == nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES) => {
                return Err(DirectoryPageErr::NoMoreEntries);
            }
            Err(st) => return Err(DirectoryPageErr::Status(st)),
        };
    if page.entries.is_empty() {
        return Err(DirectoryPageErr::BufferTooSmall(page.needed_if_empty));
    }
    let chosen = page.entries.len();
    let str_bytes: usize = page
        .entries
        .iter()
        .map(|e| (e.name.len() + 1) * 2 + (e.type_name.len() + 1) * 2)
        .sum();
    let total = (chosen + 1) * rec_size + str_bytes;
    let mut out = crate::rt::try_zeroed_bytes(total).map_err(DirectoryPageErr::Status)?;
    let mut str_off = (chosen + 1) * rec_size;
    if base_va.checked_add(total).is_none() {
        return Err(DirectoryPageErr::Status(nk_ntabi::nt_err!(
            STATUS_ACCESS_VIOLATION
        )));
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
        let name_len = u16::try_from(name_bytes)
            .map_err(|_| DirectoryPageErr::Status(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG)))?;
        let name_max = u16::try_from(name_bytes + 2)
            .map_err(|_| DirectoryPageErr::Status(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG)))?;
        let ty_len = u16::try_from(ty_bytes)
            .map_err(|_| DirectoryPageErr::Status(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG)))?;
        let ty_max = u16::try_from(ty_bytes + 2)
            .map_err(|_| DirectoryPageErr::Status(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG)))?;
        write_unicode_header(&mut out[rec_off..rec_off + 16], name_len, name_max, name_va);
        write_unicode_header(&mut out[rec_off + 16..rec_off + 32], ty_len, ty_max, ty_va);
    }
    // Note: slot `chosen` is already zeroed as the null terminator entry.
    let next_ctx = u32::try_from(start_idx + chosen).unwrap_or(u32::MAX);
    let total_u32 = u32::try_from(total)
        .map_err(|_| DirectoryPageErr::Status(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL)))?;
    Ok(DirectoryPageOut {
        bytes: out,
        next_ctx,
        total_u32,
        has_more: page.has_more,
    })
}

/// Core of `NtCreateSymbolicLinkObject` on already-captured attributes and
/// target string (with preserved `target_max_len`).
pub(super) fn create_symbolic_link_object_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: CapturedObjectAttributes,
    target: &[u16],
    target_max_len: u16,
    publish: impl FnOnce(handle::PendingHandle) -> Result<(), NtError>,
) -> NtResult {
    oa.validate_for(&object::SYMBOLIC_LINK_TYPE)?;
    rq.check_desired_access(desired_access)?;
    let name = oa.name().unwrap_or(&[]);
    let sd = crate::security::assign_created_sd_from_oa(
        Some(&oa),
        false,
        &object::SYMBOLIC_LINK_TYPE.generic_mapping_copy(),
        rq,
    )?;
    let start = super::resolve_namespace_root(oa.root_handle(), name.is_empty(), rq)?;
    let (pending_name, granted) = match super::create_link_as(
        start.as_ref(),
        name,
        target,
        target_max_len,
        oa.attributes(),
        sd.as_deref(),
        rq.mode(),
    ) {
        Ok(link) => (
            if name.is_empty() {
                super::PendingName::untracked(link)
            } else {
                super::PendingName::named(link)
            },
            object::SYMBOLIC_LINK_TYPE.resolve_access(desired_access),
        ),
        Err(e)
            if e == nk_ntabi::nt_err!(STATUS_OBJECT_NAME_COLLISION)
                && oa.attributes() & OBJ_OPENIF != 0 =>
        {
            let (existing, granted) =
                super::open_by_name_typed::<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK>(
                    nk_ntabi::ob::Handle::from_raw(oa.root()),
                    name,
                    oa.attributes(),
                    desired_access,
                    rq,
                )?;
            (super::PendingName::untracked(existing), granted)
        }
        Err(st) => {
            if crate::debug::trace_miss() {
                kprintln!(
                    "ob-miss: pid={} NtCreateSymbolicLinkObject(name={:?}, target={:?}, attrs={:#x}) -> {:#x}",
                    crate::process::process::current_pid(),
                    alloc::string::String::from_utf16_lossy(name),
                    alloc::string::String::from_utf16_lossy(target),
                    oa.attributes(),
                    st.as_raw().cast_unsigned()
                );
            }
            return Err(st);
        }
    };
    drop(start);
    let kernel_handle = handle::is_kernel_handle_open(rq, oa.attributes());
    // Keep `pending_name` (and any lookup `name_pin`) alive across reservation.
    let pending = handle::PendingHandle::reserve_typed(
        &pending_name,
        granted,
        Attributes::inheritable(oa.attributes() & OBJ_INHERIT != 0),
        kernel_handle,
    )?;
    publish(pending)?;
    pending_name.commit();
    // Windows returns `STATUS_SUCCESS` even when `OBJ_OPENIF` opened an
    // existing symbolic link (unlike events/directories).
    Ok(NtSuccess::SUCCESS)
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
    publish: impl FnOnce(handle::PendingHandle) -> Result<Option<Handle>, NtError>,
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
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }

    let dup_result = (|| -> Result<Option<Handle>, NtError> {
        let same_attrs = (options & DUPLICATE_SAME_ATTRIBUTES) != 0;
        let asks_exclusive = !same_attrs && (handle_attributes & OBJ_EXCLUSIVE) != 0;
        let asks_inherit = !same_attrs && (handle_attributes & OBJ_INHERIT) != 0;
        let is_excl = obj.is_exclusive();
        if asks_inherit && (asks_exclusive || is_excl) {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        if !is_excl {
            if asks_exclusive {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
        } else if rq.is_user() {
            // Windows 10 19045.2006: duplicating an `OBJ_EXCLUSIVE` handle in
            // user mode requires explicit `OBJ_EXCLUSIVE` in `handle_attributes`
            // (never `DUPLICATE_SAME_ATTRIBUTES`) AND the target process must
            // be the object's creating process.
            // SAFETY: `dst_proc` is a live non-null `EPROCESS` per caller contract.
            let dst_seq = unsafe { &*dst_proc }.seq();
            if !asks_exclusive || obj.exclusive_owner_seq() != Some(dst_seq) {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
        }
        let attrs = if same_attrs {
            info.attributes
        } else {
            // A copy of an audited handle is audited, whatever is asked for.
            Attributes::requested(handle_attributes)
                .with_audit_on_close(info.attributes.audit_on_close)
        };

        let ty = obj.object_type();
        let access = if (options & DUPLICATE_SAME_ACCESS) != 0 {
            info.granted
        } else {
            if (desired_access & 0x00E0_0000) != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            // On Windows, `MAXIMUM_ALLOWED` does not expand on duplicate and
            // yields 0 access when passed alone.
            let mapped = ty.map_generic(desired_access & !nk_security::access::MAXIMUM_ALLOWED);
            if rq.is_user() {
                let extra = mapped & !info.granted;
                if extra != 0 {
                    // Windows refuses access expansion on File and Key objects
                    // regardless of their security descriptors.
                    if core::ptr::eq(ty, &raw const object::FILE_TYPE)
                        || core::ptr::eq(ty, &raw const object::KEY_TYPE)
                    {
                        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
                    }
                    // Objects with no security descriptor allow expansion on
                    // Windows; objects with an SD must pass `SeAccessCheck`.
                    if obj.security_descriptor().is_some() {
                        let granted_extra = obj.check_access(extra, rq.mode(), false)?;
                        if (granted_extra & extra) != extra {
                            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
                        }
                    }
                }
            }
            mapped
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
        publish(pending)
    })();

    // Windows closes the source handle on `DUPLICATE_CLOSE_SOURCE` even when
    // the duplication itself is refused.
    if close_source {
        // SAFETY: `src_proc` is a live `EPROCESS`.
        let _ = unsafe { handle::close_in(src_proc, source_handle.as_u64(), rq) };
    }
    dup_result.map(|published| (NtSuccess::SUCCESS, published))
}

/// Core of `NtDuplicateObject`.
#[allow(clippy::too_many_arguments)]
pub(super) fn duplicate_object_core(
    rq: &Requestor<'_>,
    source_process_handle: Handle,
    source_handle: Handle,
    target_process_handle: Handle,
    publish: impl FnOnce(handle::PendingHandle) -> Result<(), NtError>,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
) -> NtResult {
    const DUPLICATE_CLOSE_SOURCE: u32 = 0x1;
    let src_proc = handle::lookup::<
        crate::process::process::Process,
        crate::process::process::ProcessDupHandle,
    >(source_process_handle, rq)?;
    let dst_proc = if target_process_handle.is_null() {
        None
    } else {
        match handle::lookup::<
            crate::process::process::Process,
            crate::process::process::ProcessDupHandle,
        >(target_process_handle, rq)
        {
            Ok(p) => Some(p.into_inner()),
            Err(err) => {
                if (options & DUPLICATE_CLOSE_SOURCE) != 0 {
                    // SAFETY: `src_proc` is pinned by `ObRef`.
                    let _ =
                        unsafe { handle::close_in(src_proc.as_ptr(), source_handle.as_u64(), rq) };
                }
                return Err(err);
            }
        }
    };
    // SAFETY: `src_proc` and `dst_proc` are pinned by `ObRef` for this call.
    unsafe {
        duplicate_object_in(
            src_proc.as_ptr(),
            source_handle,
            dst_proc
                .as_ref()
                .map_or(core::ptr::null_mut(), object::ObRef::as_ptr),
            |pending| publish(pending).map(|()| None),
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
fn refused(why: nk_object::query::Refused) -> NtError {
    match why {
        nk_object::query::Refused::NameTooLong => nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG),
        nk_object::query::Refused::Address => nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION),
    }
}

/// `ObjectTypesInformation`: every type there is. A buffer too short for
/// all of them is given the count and the types that fit whole, and is
/// told how much all of them take; one too short for the count is told
/// to bring eight bytes, as Windows tells it.
fn query_types(
    info_va: usize,
    length: u32,
    write_info: impl FnOnce(&[u8]) -> Result<(), NtError>,
    write_return_length: impl FnOnce(u32) -> Result<(), NtError>,
) -> NtResult {
    let mut all = alloc::vec::Vec::new();
    for ty in object::types() {
        all.try_reserve(1)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        all.push(type_information(ty));
    }
    let length = length as usize;
    if length < size_of::<u32>() {
        write_return_length(nk_object::query::TYPES_HEADER)?;
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let mut out = crate::rt::try_zeroed_bytes(nk_object::query::types_size(&all))?;
    nk_object::query::write_types(&mut out, &all, info_va as u64).map_err(refused)?;
    let needed =
        u32::try_from(out.len()).map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    if length < out.len() {
        let fits = nk_object::query::types_prefix(&all, length);
        write_info(&out[..fits])?;
        write_return_length(needed)?;
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    write_info(&out)?;
    write_return_length(needed)?;
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtQueryObject`.
#[allow(clippy::too_many_arguments)]
pub(super) fn query_object_core(
    rq: &Requestor<'_>,
    object_handle: Handle,
    class: u32,
    info_va: usize,
    length: u32,
    write_info: impl FnOnce(&[u8]) -> Result<(), NtError>,
    write_return_length: impl FnOnce(u32) -> Result<(), NtError>,
) -> NtResult {
    use nk_object::query;
    const OBJECT_BASIC_INFORMATION: u32 = 0;
    const OBJECT_NAME_INFORMATION: u32 = 1;
    const OBJECT_TYPE_INFORMATION: u32 = 2;
    const OBJECT_TYPES_INFORMATION: u32 = 3;
    const OBJECT_HANDLE_FLAG_INFORMATION: u32 = 4;
    const READ_CONTROL: u32 = 0x0002_0000;
    if class == OBJECT_TYPES_INFORMATION {
        return query_types(info_va, length, write_info, write_return_length);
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
            let mut attributes = info.attributes.bits();
            for (set, attribute) in [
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
            write_info(&basic.bytes())?;
            write_return_length(query::Basic::SIZE)?;
            Ok(NtSuccess::SUCCESS)
        }
        OBJECT_NAME_INFORMATION => {
            let name = super::query_name_for_info(&held)?;
            let size = query::name_size(name.as_ref().map(|name| name.len() * 2));
            let mut out = crate::rt::try_zeroed_bytes(size)?;
            let written = query::write_name(&mut out, name.as_deref(), info_va as u64);
            if written == Err(query::Refused::NameTooLong) {
                return Err(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG));
            }
            let needed =
                u32::try_from(size).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            write_return_length(needed)?;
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
                let avail_u16 =
                    u16::try_from(avail).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
                let str_va = info_va
                    .checked_add(hdr_size)
                    .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
                write_unicode_header(&mut out[..hdr_size], avail_u16, avail_u16, str_va);
                write_info(&out[..hdr_size + avail])?;
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW));
            }
            write_info(&out)?;
            Ok(NtSuccess::SUCCESS)
        }
        OBJECT_TYPE_INFORMATION => {
            let described = type_information(ty);
            let needed = described.size();
            write_return_length(
                u32::try_from(needed).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?,
            )?;
            if (length as usize) < needed {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let mut out = crate::rt::try_zeroed_bytes(needed)?;
            described
                .write(&mut out, 0, info_va as u64)
                .map_err(refused)?;
            write_info(&out)?;
            Ok(NtSuccess::SUCCESS)
        }
        OBJECT_HANDLE_FLAG_INFORMATION => {
            // `OBJECT_HANDLE_FLAG_INFORMATION`: `{ Inherit: u8, ProtectFromClose: u8 }` (2 bytes).
            let buf = [
                u8::from(info.attributes.inherit),
                u8::from(info.attributes.protect_from_close),
            ];
            write_return_length(2u32)?;
            if length < 2 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            write_info(&buf)?;
            Ok(NtSuccess::SUCCESS)
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// Core of `NtAllocateReserveObject` on already-captured object attributes.
pub(super) fn allocate_reserve_object_core(
    rq: &Requestor<'_>,
    oa: Option<CapturedObjectAttributes>,
    reserve_type: u32,
) -> Result<handle::PendingHandle, NtError> {
    let ty = match reserve_type {
        0 => &object::RESERVE_OBJECT_TYPE,
        1 => &object::IO_COMPLETION_RESERVE_TYPE,
        _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
    };
    if let Some(oa) = oa.as_ref() {
        oa.validate_for(ty)?;
    }
    let attrs_bits = oa.as_ref().map_or(0, |o| o.attributes());
    let Some(body) = object::create(ty, 16) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    // SAFETY: newly created 16-byte reserve object body.
    unsafe { body.cast::<u32>().write_unaligned(reserve_type) };
    // SAFETY: `body` carries the creator's reference.
    let held = unsafe { object::ObRef::adopt(body) };
    let handle_attrs = Attributes::inheritable((attrs_bits & OBJ_INHERIT) != 0);
    let kernel_handle = handle::is_kernel_handle_open(rq, attrs_bits);
    let pending =
        handle::PendingHandle::reserve_untyped(&held, 0x001F_0003, handle_attrs, kernel_handle)?;
    Ok(pending)
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;
    use crate::syscall::zw::{ZwCreateDirectoryObject, ZwMakeTemporaryObject};

    use nk_ntabi::io::UNICODE_STRING;
    use nk_ntabi::ob::OBJECT_ATTRIBUTES;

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
    fn there(path: &str) -> Result<(), NtError> {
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
        let dos_bad =
            unsafe { crate::object::exports::ObIsDosDeviceLocallyMapped(0, &raw mut local) };
        // SAFETY: local stack boolean.
        let dos_bad2 =
            unsafe { crate::object::exports::ObIsDosDeviceLocallyMapped(27, &raw mut local) };
        // SAFETY: local stack boolean.
        let dos_ok =
            unsafe { crate::object::exports::ObIsDosDeviceLocallyMapped(3, &raw mut local) };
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
        if there("\\Device\\NkTemporary") != Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)) {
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
                    STATUS_OBJECT_NAME_COLLISION,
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
                    Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)),
                    Err(nk_ntabi::nt_err!(STATUS_OBJECT_PATH_NOT_FOUND)),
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
        // Exclusive directory creation succeeds and cleans up on close.
        let (excl_status, excl_dir) = create("\\Device\\NkExclusiveDir", 0, KERNEL | OBJ_EXCLUSIVE);
        close(excl_dir);
        if excl_status != STATUS_SUCCESS {
            return Err("an exclusive directory could not be made");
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
