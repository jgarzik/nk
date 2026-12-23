//! Private namespaces
//! ([object namespaces](https://learn.microsoft.com/en-us/windows/win32/sync/object-namespaces)):
//! a directory with no name, which no path leads to, found by the
//! boundary descriptor it was made with. `kernel32` keeps the alias a
//! program gives one; the kernel knows the descriptor and the directory.
//!
//! The three services answer as Windows 10 19045 was measured to
//! (`ob.private-namespace`, and `nk_object::boundary` for what a
//! descriptor may hold). The list of namespaces is the namespace's, under
//! its lock (`super::register_private`).
//!
//! What is not Windows': a descriptor's flags are not acted on (bit 0
//! asks for the caller's app-container SID to be added, and NK runs no
//! app containers; Windows refuses bit 1 with an access violation, for a
//! reason not found). `OBJ_EXCLUSIVE` is refused, as for any directory.

#![deny(unsafe_code)]

use super::handle;
use super::object;
use crate::syscall::capture::{CapturedObjectAttributes, Requestor};
use alloc::vec::Vec;
use nk_ntabi::ob::{
    Handle, OBJ_EXCLUSIVE, OBJ_FORCE_ACCESS_CHECK, OBJ_INHERIT, OBJ_OPENLINK, OBJ_PERMANENT,
};
use nk_ntabi::status::*;
use nk_object::boundary::{self, Kind};
use nk_object::handles::Attributes;

/// Parse a captured boundary descriptor into its canonical namespace key.
/// With `holder`, the caller must also hold every SID in it and stand no
/// lower than its integrity label, as Windows asks of whoever makes a
/// namespace and of nobody who opens one: `STATUS_ACCESS_DENIED` otherwise.
fn key(bytes: &[u8], holder: bool) -> Result<Vec<u8>, NtError> {
    let parsed = boundary::parse(bytes).map_err(|error| match error {
        boundary::Error::Invalid => nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER),
        boundary::Error::DuplicateName => nk_ntabi::nt_err!(STATUS_DUPLICATE_NAME),
        boundary::Error::DuplicateLabel => nk_ntabi::nt_err!(STATUS_DUPLICATE_OBJECTID),
        boundary::Error::NoMemory => nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES),
    })?;
    if holder {
        let token = crate::security::token::snapshot_current_effective()
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED))?;
        let holds_all = parsed
            .items()
            .filter(|item| item.kind == Kind::Sid)
            .all(|item| crate::security::token_is_member(&token, item.data));
        // A token with no label stands at the lowest level.
        let above = parsed
            .label_level()
            .is_some_and(|level| level > token.integrity_level());
        if !holds_all || above {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
    }
    let mut key = crate::rt::try_zeroed_bytes(parsed.key_size())?;
    parsed.write_key(&mut key);
    Ok(key)
}

/// Core of `NtCreatePrivateNamespace` on already-captured object attributes
/// and boundary descriptor bytes.
pub(super) fn create_private_namespace_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    descriptor_bytes: &[u8],
) -> Result<handle::PendingHandle, NtError> {
    let key = key(descriptor_bytes, rq.is_user())?;
    let attributes = oa.as_ref().map_or(0, |oa| oa.attributes());
    if let Some(oa) = oa.as_ref() {
        if oa.name().is_some_and(|name| !name.is_empty()) || !oa.root().is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
        }
        if attributes & OBJ_OPENLINK != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        // Windows makes the directory exclusive to the caller's process;
        // NK has no exclusive directories (`create_directory_object`).
        if attributes & OBJ_EXCLUSIVE != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
        }
    }
    let descriptor = crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        true,
        &object::DIRECTORY_TYPE.generic_mapping_copy(),
        rq,
    )?;
    let (directory, _) = super::create_directory_with_sd_ref(
        None,
        &[],
        attributes & OBJ_PERMANENT != 0,
        false,
        descriptor.as_deref(),
        rq,
    )?;
    // The handle is claimed before the boundary names the directory, so
    // that a namespace on the list always has a handle whose closing
    // takes it off.
    let pending = handle::PendingHandle::reserve_typed(
        &directory,
        object::DIRECTORY_TYPE.resolve_access(desired_access),
        Attributes {
            inherit: attributes & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        handle::is_kernel_handle_open(rq, attributes),
    )?;
    super::register_private(key, &directory)?;
    Ok(pending)
}

/// Core of `NtOpenPrivateNamespace` on already-captured object attributes
/// and boundary descriptor bytes.
pub(super) fn open_private_namespace_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    descriptor_bytes: &[u8],
) -> Result<handle::PendingHandle, NtError> {
    let key = key(descriptor_bytes, false)?;
    let attributes = oa.as_ref().map_or(0, |oa| oa.attributes());
    let directory =
        super::find_private(&key).ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_PATH_NOT_FOUND))?;
    let granted = super::check_access_typed(
        &directory,
        desired_access,
        rq,
        attributes & OBJ_FORCE_ACCESS_CHECK != 0,
    )?;
    let pending = handle::PendingHandle::reserve_typed(
        &directory,
        granted,
        Attributes {
            inherit: attributes & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        handle::is_kernel_handle_open(rq, attributes),
    )?;
    Ok(pending)
}

/// `NtDeletePrivateNamespace`
/// ([`ClosePrivateNamespace`](https://learn.microsoft.com/en-us/windows/win32/api/namespaceapi/nf-namespaceapi-closeprivatenamespace)
/// with `PRIVATE_NAMESPACE_FLAG_DESTROY` is its caller): the namespace
/// whose directory `namespace_handle` names, with `DELETE`, is found by
/// its boundary no more. The handle stays open and the directory and
/// what is in it stay as they are. A directory that is no namespace's is
/// `STATUS_INVALID_HANDLE`.
pub(crate) fn delete_private_namespace(rq: &Requestor<'_>, namespace_handle: Handle) -> NtResult {
    let directory =
        handle::lookup::<object::DirectoryBody, object::DirectoryDelete>(namespace_handle, rq)?
            .into_inner();
    if super::unregister_private(&directory) {
        Ok(NtSuccess::SUCCESS)
    } else {
        Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))
    }
}
