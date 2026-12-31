//! `NtCreate*` and `NtOpen*` of an object that is all there once it is made:
//! named or not, with the security, the name and the handle every type's
//! service gives one in the same way.

#![deny(unsafe_code)]

use super::handle::{self, PendingHandle};
use super::object::{ObRef, TypedBody};
use super::{Inserted, insert_named_typed, open_by_name_typed, resolve_namespace_root, security};
use crate::lib::object::handles::Attributes;
use crate::syscall::capture::{CapturedObjectAttributes, Requestor};
use alloc::vec::Vec;
use nk_ntabi::ob::{Handle, OBJ_INHERIT};
use nk_ntabi::status::*;

/// Make a `T` with `make`, which is given the name to keep in the object's
/// header, if there is one, and `publish` a handle to it, or to the one of
/// its name that was there (`OBJ_OPENIF`). Returns whether one was.
pub(crate) fn create<T: TypedBody>(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    make: impl FnOnce(Option<&[u16]>) -> Option<ObRef<T>>,
    publish: impl FnOnce(PendingHandle) -> Result<(), NtError>,
) -> Result<bool, NtError> {
    if let Some(oa) = &oa {
        oa.validate_for(T::TYPE)?;
    }
    let attributes = oa.as_ref().map_or(0, |oa| oa.attributes());
    rq.check_desired_access(desired_access)?;
    let access = crate::security::assign_created_sd_for_type(oa.as_ref(), T::TYPE, false, rq)?;
    let name = oa.as_ref().and_then(|oa| oa.name()).unwrap_or(&[]);
    let made = make((!name.is_empty()).then(|| super::leaf(name)))
        .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    if let Some(access) = &access
        && !security::set_typed(&made, access)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    let inserted = match &oa {
        Some(oa) if !name.is_empty() => {
            let start = resolve_namespace_root(Handle::from_raw(oa.root()), false, rq)?;
            insert_named_typed(start.as_ref(), name, made, attributes, rq)?
        }
        _ => Inserted::unnamed(made),
    };
    let (object, granted, existed) =
        inserted.authorize_or_resolve(desired_access, attributes, rq)?;
    publish(reserve(rq, &object, granted, attributes)?)?;
    object.commit();
    Ok(existed)
}

/// Open the `T` that the attributes name.
pub(crate) fn open<T: TypedBody>(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: CapturedObjectAttributes,
) -> Result<PendingHandle, NtError> {
    oa.validate_for(T::TYPE)?;
    let (root, attributes) = (Handle::from_raw(oa.root()), oa.attributes());
    let name: Vec<u16> = oa.into_name().unwrap_or_default();
    let (object, granted) = open_by_name_typed::<T>(root, &name, attributes, desired_access, rq)?;
    reserve(rq, &object, granted, attributes)
}

fn reserve<T: TypedBody>(
    rq: &Requestor<'_>,
    object: &ObRef<T>,
    granted: u32,
    attributes: u32,
) -> Result<PendingHandle, NtError> {
    PendingHandle::reserve_typed(
        object,
        granted,
        Attributes::inheritable(attributes & OBJ_INHERIT != 0),
        handle::is_kernel_handle_open(rq, attributes),
    )
}
