//! WDK driver DDI exports extracted from `kernel/object/object.rs`.

#![allow(non_snake_case)]

use super::super::object::*;
use crate::kcore::seh::{DriverCall, Guard};
use crate::lib::object::header::FIRST_TYPE_INDEX;
use crate::memory::pool;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::OB_TYPE_SECURITY_REQUIRED as SECURITY_REQUIRED;
use nk_ntabi::ob::{
    GENERIC_MAPPING, OB_INFOMASK_NAME, OBJECT_HEADER, OBJECT_HEADER_NAME_INFO, OBJECT_TYPE,
    OBJECT_TYPE_INITIALIZER,
};
use nk_ntabi::status::*;

/// [`IoGetFileObjectGenericMapping`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetfileobjectgenericmapping):
/// what the generic rights stand for in a file. The answer points into
/// the file type itself, at the mapping an open's desired access is
/// mapped with, so a file system that checks access against it and the
/// I/O manager cannot disagree. It is never written.
#[allow(non_snake_case)]
pub(crate) extern "C" fn IoGetFileObjectGenericMapping() -> *const GENERIC_MAPPING {
    FILE_TYPE.generic_mapping()
}

/// `ObCreateObjectType` (exported, undocumented; `doc/BUGS.md`): make a
/// type of object named `name` from `initializer`, and give its address.
/// Parameter checks (inferred from inbox callers; unmeasured, see
/// `doc/BUGS.md`):
/// a missing or empty name, or one of an odd length, a missing initializer,
/// one of the wrong length, with invalid attributes Windows refuses or with
/// flags it does not know, stops at a
/// breakpoint and then fails with `STATUS_INVALID_PARAMETER`; a name
/// with a backslash is `STATUS_OBJECT_NAME_INVALID`; a name a type has
/// already is `STATUS_OBJECT_NAME_COLLISION`.
///
/// Procedures registered on a driver-created type are dispatched through
/// `ke::seh::DriverCall`.
///
/// # Safety
/// `name` and `initializer` are null or readable as their structures;
/// `object_type` is writable.
pub(crate) unsafe extern "C" fn ObCreateObjectType(
    name: *const UNICODE_STRING,
    initializer: *const OBJECT_TYPE_INITIALIZER,
    _reserved: *mut c_void,
    object_type: *mut *const ObjectType,
) -> NTSTATUS {
    if name.is_null() || initializer.is_null() || object_type.is_null() {
        crate::arch::driver_breakpoint();
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees non-null `name` is a readable `UNICODE_STRING`.
    let wide = unsafe { crate::rtl::copy_unicode(name) };
    // SAFETY: caller guarantees non-null `initializer` is readable.
    let info = unsafe { initializer.read_unaligned() };
    // SAFETY: per the contract.
    let length = unsafe { (*name).Length };
    if length == 0
        || length % 2 != 0
        || info.InvalidAttributes & !nk_ntabi::ob::OBJ_VALID_ATTRIBUTES != 0
        || usize::from(info.Length) != size_of::<OBJECT_TYPE_INITIALIZER>()
        || info.ObjectTypeFlags >> 8 >= 2
    {
        crate::arch::driver_breakpoint();
        return STATUS_INVALID_PARAMETER;
    }
    if wide.contains(&u16::from(b'\\')) {
        return STATUS_OBJECT_NAME_INVALID;
    }
    let mut chars = alloc::vec::Vec::new();
    if chars.try_reserve_exact(wide.len()).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    chars.extend_from_slice(&wide);
    // Pre-allocate the `ObjectType` slot fallibly outside `MAKING.lock()` so
    // OOM returns `STATUS_INSUFFICIENT_RESOURCES` instead of panicking under a spinlock.
    let mut ty_slot = alloc::vec::Vec::<ObjectType>::new();
    if ty_slot.try_reserve_exact(1).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let making = MAKING.lock();
    let taken = |ty: &ObjectType| crate::lib::rtl::names_equal(ty.name(), chars.as_slice());
    let made = || MADE.iter().map_while(|ty| type_at_ptr(ty));
    if TYPES.iter().any(|ty| taken(ty)) || made().any(taken) {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    let slot = made().count();
    if slot == DRIVER_TYPES {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let Ok(offset) = u8::try_from(TYPES.len() + slot) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Some(index) = FIRST_TYPE_INDEX.checked_add(offset) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let chars: &'static [u16] = alloc::vec::Vec::leak(chars);
    let mut ty = ObjectType::new(index, chars, None);
    ty.0.get_mut().TypeInfo = info;
    ty_slot.push(ty);
    let ty: &'static ObjectType = &alloc::vec::Vec::leak(ty_slot)[0];
    MADE[slot].store(core::ptr::from_ref(ty).cast_mut(), Ordering::Release);
    drop(making);
    // SAFETY: per the contract.
    unsafe { object_type.write_unaligned(ty) };
    STATUS_SUCCESS
}

/// `ObCheckObjectAccess`: evaluate `access_state`'s remaining desired access
/// against `object`'s security descriptor using `SeAccessCheck`.
///
/// # Safety
/// `object` is a live OB object body; `access_state` points to a valid
/// `ACCESS_STATE`; `status_out` is writable.
pub(crate) unsafe extern "C" fn ObCheckObjectAccess(
    object: *mut c_void,
    access_state: *mut c_void,
    _type_mutex_locked: u8,
    access_mode: i8,
    status_out: *mut NTSTATUS,
) -> u8 {
    if object.is_null() || access_state.is_null() || status_out.is_null() {
        if !status_out.is_null() {
            // SAFETY: per the contract.
            unsafe { status_out.write(STATUS_INVALID_PARAMETER) };
        }
        return 0;
    }
    let body = object.cast::<u8>();
    let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
    // SAFETY: `body` is a live OB object.
    let ty = unsafe { type_of(body) };
    let rem_ptr = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            RemainingDesiredAccess
        ))
        .cast::<u32>();
    // SAFETY: `as_ptr` points to caller-owned `ACCESS_STATE`.
    let desired = unsafe { rem_ptr.read_unaligned() };
    let prev_ptr = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            PreviouslyGrantedAccess
        ))
        .cast::<u32>();
    // SAFETY: `as_ptr` points to caller-owned `ACCESS_STATE`.
    let prev_granted = unsafe { prev_ptr.read_unaligned() };
    let subject_ctx = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            SubjectSecurityContext
        ))
        .cast();
    if desired == 0 {
        // SAFETY: per the contract.
        unsafe { status_out.write(STATUS_SUCCESS) };
        return 1;
    }
    if access_mode == nk_ntabi::io::KERNEL_MODE {
        let granted = ty.resolve_access(desired);
        // SAFETY: caller guarantees `as_ptr` is writable.
        unsafe { prev_ptr.write_unaligned(prev_granted | granted) };
        // SAFETY: caller guarantees `as_ptr` is writable.
        unsafe { rem_ptr.write_unaligned(0) };
        // SAFETY: caller guarantees `status_out` is writable.
        unsafe { status_out.write(STATUS_SUCCESS) };
        return 1;
    }
    let mapping = ty.generic_mapping_copy();
    let mut granted = 0u32;
    let mut status = nk_ntabi::status::STATUS_ACCESS_DENIED;
    let check = |sd: Option<&[u8]>| match sd {
        None => {
            granted = ty.resolve_access(desired);
            status = STATUS_SUCCESS;
            1
        }
        Some(sd_bytes) => {
            // SAFETY: `subject_ctx` is a live subject security context inside `as_ptr`.
            let res = unsafe {
                crate::security::access::check_subject_sd_slice(
                    sd_bytes,
                    subject_ctx,
                    mapping,
                    desired,
                    prev_granted,
                    crate::syscall::capture::PreviousMode::from_raw(access_mode),
                )
            };
            match res {
                Ok(g) => {
                    granted = g;
                    status = STATUS_SUCCESS;
                    1
                }
                Err(st) => {
                    granted = 0;
                    status = st.as_raw();
                    0
                }
            }
        }
    };
    // SAFETY: `body` is a live OB object.
    let allowed = match unsafe { super::super::security::with_object_sd(body, check) } {
        Ok(a) => a,
        Err(st) => {
            status = st.as_raw();
            0
        }
    };
    if allowed != 0 {
        // SAFETY: caller guarantees `as_ptr` is readable.
        let cur_prev = unsafe { prev_ptr.read_unaligned() };
        // SAFETY: caller guarantees `as_ptr` is writable.
        unsafe { prev_ptr.write_unaligned(cur_prev | granted) };
        // SAFETY: caller guarantees `as_ptr` is writable.
        unsafe { rem_ptr.write_unaligned(0) };
        // SAFETY: caller guarantees `status_out` is writable.
        unsafe { status_out.write(STATUS_SUCCESS) };
        1
    } else {
        // SAFETY: per the contract.
        unsafe { status_out.write(status) };
        0
    }
}

/// `ObCheckCreateObjectAccess`: check whether `access_state`'s subject holds
/// `create_access` on `directory_object` using `SeAccessCheck`.
///
/// # Safety
/// `directory_object` is a live OB object; `access_state` points to a valid
/// `ACCESS_STATE`; `access_status` is writable.
pub(crate) unsafe extern "C" fn ObCheckCreateObjectAccess(
    directory_object: *mut c_void,
    create_access: u32,
    access_state: *mut c_void,
    _component_name: *const UNICODE_STRING,
    _type_mutex_locked: u8,
    access_mode: i8,
    access_status: *mut NTSTATUS,
) -> u8 {
    if directory_object.is_null() || access_state.is_null() || access_status.is_null() {
        if !access_status.is_null() {
            // SAFETY: per the contract.
            unsafe { access_status.write(STATUS_INVALID_PARAMETER) };
        }
        return 0;
    }
    if access_mode == nk_ntabi::io::KERNEL_MODE || create_access == 0 {
        // SAFETY: per the contract.
        unsafe { access_status.write(STATUS_SUCCESS) };
        return 1;
    }
    let body = directory_object.cast::<u8>();
    let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
    // SAFETY: `body` is a live OB object.
    let ty = unsafe { type_of(body) };
    let subject_ctx = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            SubjectSecurityContext
        ))
        .cast();
    let mut status = nk_ntabi::status::STATUS_ACCESS_DENIED;
    let check = |sd: Option<&[u8]>| match sd {
        None => {
            status = STATUS_SUCCESS;
            1
        }
        Some(sd_bytes) => {
            // SAFETY: `subject_ctx` is a live subject security context inside `as_ptr`.
            let res = unsafe {
                crate::security::access::check_subject_sd_slice(
                    sd_bytes,
                    subject_ctx,
                    ty.generic_mapping_copy(),
                    create_access,
                    0,
                    crate::syscall::capture::PreviousMode::from_raw(access_mode),
                )
            };
            match res {
                Ok(_) => {
                    status = STATUS_SUCCESS;
                    1
                }
                Err(st) => {
                    status = st.as_raw();
                    0
                }
            }
        }
    };
    // SAFETY: `body` is a live OB object.
    let allowed = match unsafe { super::super::security::with_object_sd(body, check) } {
        Ok(a) => a,
        Err(st) => {
            status = st.as_raw();
            0
        }
    };
    // SAFETY: per the contract.
    unsafe { access_status.write(if allowed != 0 { STATUS_SUCCESS } else { status }) };
    u8::from(allowed != 0)
}

/// `ObAssignSecurity`: compute and assign an object's initial security
/// descriptor from `parent_descriptor` and `access_state->SecurityDescriptor`
/// via `SeAssignSecurity`, logging the resulting descriptor into `ob::security`.
///
/// # Safety
/// Pointers are valid per the NT `ObAssignSecurity` contract.
pub(crate) unsafe extern "C" fn ObAssignSecurity(
    access_state: *mut c_void,
    parent_descriptor: *mut c_void,
    object: *mut c_void,
    object_type: *const ObjectType,
) -> NTSTATUS {
    if access_state.is_null() || object.is_null() || object_type.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(ty) = ObjectType::from_driver_addr(object_type.addr()) else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    };
    let body = object.cast::<u8>();
    let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
    let sd_ptr = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            SecurityDescriptor
        ))
        .cast::<*mut c_void>();
    // SAFETY: `as_ptr` is caller-owned `ACCESS_STATE`.
    let explicit_sd = unsafe { sd_ptr.read_unaligned() };
    let subject_ctx = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            SubjectSecurityContext
        ))
        .cast();
    let is_dir = core::ptr::eq(ty, &raw const DIRECTORY_TYPE);
    let mut new_sd = core::ptr::null_mut();
    // SAFETY: `parent_descriptor` and `explicit_sd` are null or valid security
    // descriptors; `subject_ctx` is a live subject security context.
    let st = unsafe {
        crate::security::descriptor::assign_security_raw(
            parent_descriptor,
            explicit_sd,
            &raw mut new_sd,
            is_dir,
            subject_ctx,
            ty.generic_mapping(),
        )
    };
    if st != STATUS_SUCCESS {
        return st;
    }
    // SAFETY: `new_sd` is a pool block allocated by `assign_security_raw`.
    let copied = unsafe { crate::security::Copies::of(new_sd.cast()) };
    // SAFETY: free the temporary descriptor returned by `assign_security_raw`.
    drop(unsafe { pool::PoolBlock::adopt(new_sd.cast()) });
    let Some(copies) = copied else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let parts = copies.parts();
    let Ok(mut rel) = crate::rt::try_zeroed_bytes(parts.relative_length()) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    if parts.write_relative(&mut rel).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    drop(copies);
    let proc = ty.security_procedure();
    if proc.is_some() {
        let mut rel = rel;
        let rel_ptr = rel.as_mut_ptr();
        let Ok(rel_len) = u32::try_from(rel.len()) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        return crate::kcore::seh::drop_on_unwind(rel, |_| {
            let mut info = 0u32;
            let mut len = rel_len;
            let mut obj_sd = core::ptr::null_mut();
            // SAFETY: `body` is a live OB object of `ty`; `rel` is a valid
            // self-relative SD freed on both normal return and SEH unwind.
            unsafe {
                proc.call(
                    (
                        body.cast(),
                        super::super::security::ASSIGN_SECURITY_DESCRIPTOR,
                        &raw mut info,
                        rel_ptr.cast(),
                        &raw mut len,
                        &raw mut obj_sd,
                        0,
                        ty.generic_mapping(),
                        nk_ntabi::io::KERNEL_MODE,
                    ),
                    ty.procedure_guard(proc, &Guard::Nothing),
                )
                .unwrap_or(STATUS_SUCCESS)
            }
        });
    }
    // SAFETY: `body` is a live OB object.
    if !unsafe { super::super::security::set(body, &rel) } {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    STATUS_SUCCESS
}

/// `ObQueryNameInfo`: return the `OBJECT_HEADER_NAME_INFO` pointer preceding
/// `object`'s `OBJECT_HEADER`, or null if the object is unnamed.
///
/// # Safety
/// `object` must be a live OB object body pointer.
pub(crate) unsafe extern "C" fn ObQueryNameInfo(
    object: *mut c_void,
) -> *mut OBJECT_HEADER_NAME_INFO {
    if object.is_null() {
        return core::ptr::null_mut();
    }
    let body = object.cast::<u8>();
    // SAFETY: per the contract, `body` is a live OB object body.
    let info_mask = unsafe { (*header!(body)).InfoMask.load(Ordering::Relaxed) };
    if info_mask & OB_INFOMASK_NAME == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: `OBJECT_HEADER_NAME_INFO` sits immediately before `OBJECT_HEADER`.
    unsafe { header!(body).cast::<OBJECT_HEADER_NAME_INFO>().sub(1) }
}

/// `ObSetHandleAttributes`: update inherit/protect flags on a handle.
///
/// # Safety
/// `handle_flags` points to a readable 2-byte `OBJECT_HANDLE_FLAG_INFORMATION`.
pub(crate) unsafe extern "C" fn ObSetHandleAttributes(
    handle: nk_ntabi::ob::Handle,
    handle_flags: *const u8,
    previous_mode: i8,
) -> NTSTATUS {
    if handle.is_null() || handle_flags.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `handle_flags` points to a readable 2-byte struct.
    let inherit = unsafe { handle_flags.read() } != 0;
    // SAFETY: byte 1 lies within the 2-byte `OBJECT_HANDLE_FLAG_INFORMATION`.
    let protect_from_close = unsafe { handle_flags.wrapping_add(1).read() } != 0;
    // SAFETY: `previous_mode` is the caller-supplied `KPROCESSOR_MODE`.
    let rq = unsafe {
        crate::syscall::capture::Requestor::from_mode(
            crate::syscall::capture::PreviousMode::from_raw(previous_mode),
        )
    };
    super::super::handle::set_attributes(
        handle.as_u64(),
        crate::lib::object::handles::Attributes {
            inherit,
            protect_from_close,
            audit_on_close: false,
        },
        &rq,
    )
}

/// `ObSetSecurityDescriptorInfo`: modify an object's security descriptor.
///
/// When `objects_security_descriptor` points at `OBJECT_HEADER.SecurityDescriptor`
/// (the standard OB object case, including `win32kbase!ApplySecurityAttributesToWinsta`),
/// the descriptor is read from and logged back into the deduplicated OB security
/// descriptor store (`ob::security`), supplying Windows' default descriptor as
/// the baseline if the object has none yet.
///
/// # Safety
/// Pointers follow the NT `ObSetSecurityDescriptorInfo` contract.
pub(crate) unsafe extern "C" fn ObSetSecurityDescriptorInfo(
    object: *mut c_void,
    security_information: *const u32,
    security_descriptor: *mut c_void,
    objects_security_descriptor: *mut *mut c_void,
    _pool_type: u32,
    generic_mapping: *const GENERIC_MAPPING,
) -> NTSTATUS {
    if object.is_null()
        || security_information.is_null()
        || security_descriptor.is_null()
        || objects_security_descriptor.is_null()
        || generic_mapping.is_null()
    {
        return STATUS_INVALID_PARAMETER;
    }
    let body = object.cast::<u8>();
    // SAFETY: `body` is a live OB object body.
    let hdr_sd_field = unsafe { &raw mut (*header!(body)).SecurityDescriptor };
    if core::ptr::eq(objects_security_descriptor, hdr_sd_field) {
        // CAS retry loop so concurrent updates to disjoint security-descriptor
        // components (e.g. Owner vs DACL) merge cleanly instead of clobbering.
        for _ in 0..16 {
            // SAFETY: `body` is a live OB object; obtain a referenced baseline SD.
            let (expected_slot, old_ref, used_default) = unsafe {
                let cur = super::super::security::reference(body);
                if !cur.is_null() {
                    (cur, cur, false)
                } else {
                    let Some(def) = crate::security::default_device_sd() else {
                        return STATUS_INSUFFICIENT_RESOURCES;
                    };
                    (core::ptr::null_mut(), def.into_raw(), true)
                }
            };
            let mut working: *mut c_void = old_ref.cast();
            // SAFETY: `working` points to a valid self-relative SD; `set_security_info_raw`
            // allocates a new pool block in `working` on success without freeing `old_ref`.
            let st = unsafe {
                crate::security::descriptor::set_security_info_raw(
                    security_information,
                    security_descriptor,
                    &raw mut working,
                    generic_mapping,
                )
            };
            // Keep `old_ref` pinned across `security::compare_and_set` so its
            // pool address cannot be freed and reused by a concurrent SD update
            // (pointer-reuse ABA).
            let release_old = || {
                if used_default {
                    // SAFETY: pool block is uniquely owned and no longer referenced.
                    drop(unsafe { pool::PoolBlock::adopt(old_ref) });
                } else {
                    // SAFETY: matches `super::super::security::reference(body)` above.
                    unsafe { super::super::security::release_many(old_ref, 1) };
                }
            };
            if st != STATUS_SUCCESS {
                release_old();
                if crate::debug::trace_miss() {
                    crate::debug::print(format_args!(
                        "ob-setsd-err: st={:#x}\n",
                        st.cast_unsigned()
                    ));
                }
                return st;
            }
            // Copy the newly constructed self-relative SD into the OB descriptor store
            // and free the temporary pool block returned by `SeSetSecurityDescriptorInfo`.
            // SAFETY: `working` is a valid self-relative SD pool block from `SeSetSecurityDescriptorInfo`.
            let copied = unsafe { crate::security::Copies::of(working.cast()) };
            // SAFETY: `working` was allocated from pool by `SeSetSecurityDescriptorInfo`.
            drop(unsafe { pool::PoolBlock::adopt(working.cast()) });
            let Some(copies) = copied else {
                release_old();
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            let parts = copies.parts();
            let Ok(mut rel) = crate::rt::try_zeroed_bytes(parts.relative_length()) else {
                release_old();
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            if parts.write_relative(&mut rel).is_err() {
                release_old();
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            // SAFETY: `body` is a live OB object.
            let cas_res =
                unsafe { super::super::security::compare_and_set(body, expected_slot, &rel) };
            release_old();
            match cas_res {
                Ok(true) => return STATUS_SUCCESS,
                Ok(false) => continue,
                Err(()) => return STATUS_INSUFFICIENT_RESOURCES,
            }
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // Non-header descriptor slot (e.g. `DEVICE_OBJECT.SecurityDescriptor`):
    // forward directly to `set_security_info_raw`.
    // SAFETY: per the contract.
    unsafe {
        crate::security::descriptor::set_security_info_raw(
            security_information,
            security_descriptor,
            objects_security_descriptor,
            generic_mapping,
        )
    }
}

/// `ObWaitForSingleObject`: wait on an object handle (kernel-mode wrapper around
/// `NtWaitForSingleObject`).
///
/// # Safety
/// `timeout` is null or points to a readable `LARGE_INTEGER`.
pub(crate) unsafe extern "C" fn ObWaitForSingleObject(
    handle: nk_ntabi::ob::Handle,
    alertable: u8,
    timeout: *const i64,
) -> NTSTATUS {
    // SAFETY: kernel-mode export runs in kernel context.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let timeout_val = (!timeout.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `timeout` points to a readable `LARGE_INTEGER`.
        unsafe { timeout.read_unaligned() }
    });
    match super::super::event::wait_for_single_object_inner(&rq, handle, alertable, timeout_val) {
        Ok(st) => st.as_raw(),
        Err(e) => e.as_raw(),
    }
}

/// `ObWaitForMultipleObjects`: wait on an array of object handles.
///
/// Microsoft publishes no prototype. `win32kfull.sys` calls it for
/// `MsgWaitForMultipleObjectsEx` with seven arguments, and the pinned
/// kernel uses them so: `access_mode` (one byte) is the mode the handles
/// are looked up in, where user mode needs `SYNCHRONIZE` on each and takes
/// no kernel handle; `wait_type`, `wait_mode` (one byte), `alertable` (one
/// byte) and `timeout` are what `KeWaitForMultipleObjects` is given. The
/// handle array is the caller's own, in kernel memory, whatever the mode.
/// The count, the kind of wait and the handles are judged as
/// `NtWaitForMultipleObjects` judges them
/// (`object::event::wait_on_handles`).
///
/// # Safety
/// `handles` points to `count` handles; `timeout` is null or readable.
pub(crate) unsafe extern "C" fn ObWaitForMultipleObjects(
    count: u32,
    handles: *const nk_ntabi::ob::Handle,
    access_mode: i8,
    wait_type: u32,
    wait_mode: i8,
    alertable: u8,
    timeout: *const i64,
) -> NTSTATUS {
    let (n, all) = match super::super::event::wait_shape(count, wait_type) {
        Ok(shape) => shape,
        Err(refused) => return refused.as_raw(),
    };
    let mut named = [nk_ntabi::ob::Handle::NULL; super::super::event::MAXIMUM_WAIT_HANDLES];
    for (index, handle) in named.iter_mut().enumerate().take(n) {
        // SAFETY: `handles` points to `count` handles, and `index < count`.
        *handle = unsafe { handles.wrapping_add(index).read_unaligned() };
    }
    let timeout = (!timeout.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `timeout` points to a readable `LARGE_INTEGER`.
        unsafe { timeout.read_unaligned() }
    });
    // SAFETY: the mode the caller, a driver, asks the handles to be looked
    // up in; nothing is read through the requestor but the handles.
    let rq = unsafe {
        crate::syscall::capture::Requestor::from_mode(
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
        )
    };
    match super::super::event::wait_on_handles(
        &rq,
        &named[..n],
        all,
        crate::syscall::capture::PreviousMode::from_raw(wait_mode),
        alertable != 0,
        timeout,
    ) {
        Ok(ended) => ended.as_raw(),
        Err(refused) => refused.as_raw(),
    }
}

/// `ObDeleteCapturedInsertInfo`: free captured object-creation info (no-op).
pub(crate) extern "C" fn ObDeleteCapturedInsertInfo(_object: *mut c_void) {}

/// `ObReferenceObjectSafe`: increment `object`'s reference count only if it is
/// currently greater than zero. Returns `1` if referenced, `0` if already dying.
///
/// # Safety
/// `object` must point to an OB object body whose header storage is still readable.
pub(crate) unsafe extern "C" fn ObReferenceObjectSafe(object: *mut c_void) -> u8 {
    if object.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let count = unsafe { pointer_count(object.cast()) };
    let ok = count
        .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
            (c > 0).then(|| c + 1)
        })
        .is_ok();
    u8::from(ok)
}

/// `ObDuplicateObject`: duplicate `source_handle` from `source_process` into
/// `target_process` (kernel-object-pointer form of `NtDuplicateObject`).
///
/// # Safety
/// `source_process` and `target_process` are live `EPROCESS` pointers;
/// `target_handle` is null or writable.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn ObDuplicateObject(
    source_process: *mut crate::process::process::Process,
    source_handle: nk_ntabi::ob::Handle,
    target_process: *mut crate::process::process::Process,
    target_handle: *mut nk_ntabi::ob::Handle,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
    previous_mode: i8,
) -> NTSTATUS {
    if source_process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let prev = crate::syscall::capture::PreviousMode::from_raw(previous_mode);
    // `ObDuplicateObject` is a kernel-mode API: `previous_mode` governs source
    // handle and access validation, while `target_handle` is always a kernel
    // out-pointer (even when `previous_mode == UserMode`, e.g. `win32kbase`
    // duplicating a client DComp shared-section handle into `dwm.exe`).
    // SAFETY: `previous_mode` is the caller-supplied trustworthiness mode of `ObDuplicateObject`.
    let rq = unsafe { crate::syscall::capture::Requestor::from_mode(prev) };
    // SAFETY: `source_process` and `target_process` are live `EPROCESS` pointers
    // (or `target_process` is null).
    match unsafe {
        super::super::directory::duplicate_object_in(
            source_process,
            source_handle,
            target_process,
            |pending| pending.publish().map(Some),
            desired_access,
            handle_attributes,
            options,
            &rq,
        )
    } {
        Ok((st, duplicated)) => {
            if let Some(h) = duplicated
                && !target_handle.is_null()
            {
                // SAFETY: `target_handle` is a writable kernel pointer per the contract.
                unsafe { target_handle.write_unaligned(h) };
            }
            st.as_raw()
        }
        Err(e) => e.as_raw(),
    }
}

/// [`ObGetObjectType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obgetobjecttype):
/// return the `OBJECT_TYPE` pointer of a live kernel object.
///
/// # Safety
/// `object` is a live object body created by the object manager.
pub(crate) unsafe extern "C" fn ObGetObjectType(object: *mut c_void) -> *const OBJECT_TYPE {
    if object.is_null() {
        return core::ptr::null();
    }
    // SAFETY: per the contract.
    let ty = unsafe { type_of(object.cast()) };
    ty.0.get()
}

/// [`ObCreateObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obcreateobject):
/// allocate an object of `object_type` and `body_size` bytes with captured
/// `OBJECT_ATTRIBUTES`, ready for [`ObInsertObject`].
///
/// # Safety
/// `object_type` is a valid `OBJECT_TYPE`; `object_attributes` is null or
/// satisfies `probe_mode`; `object` is writable.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn ObCreateObject(
    probe_mode: i8,
    object_type: *const ObjectType,
    object_attributes: *const nk_ntabi::ob::OBJECT_ATTRIBUTES,
    _ownership_mode: i8,
    _parse_context: *mut c_void,
    body_size: u32,
    _paged_pool_charge: u32,
    _non_paged_pool_charge: u32,
    object: *mut *mut c_void,
) -> NTSTATUS {
    if object_type.is_null() || object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(ty) = ObjectType::from_driver_addr(object_type.addr()) else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    };
    // Refuse driver `ObCreateObject` for NK-private types (`SafeBody` types,
    // `PROCESS_TYPE`, `THREAD_TYPE`) so a misbehaving driver cannot mint
    // arbitrary-size zeroed bodies that kernel code later borrows.
    if ty.is_nk_private() {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    let probe_mode = crate::syscall::capture::PreviousMode::from_raw(probe_mode);
    // SAFETY: `object_attributes` is null or validated by `capture_object_attributes`.
    let oa = match unsafe {
        crate::syscall::capture::ddi::capture_object_attributes(object_attributes, probe_mode)
    } {
        Ok(oa) => oa,
        Err(st) => return st.as_raw(),
    };
    let (root, path, attributes, sd) = match oa {
        Some(mut oa) => {
            let sd = match oa.take_security_descriptor() {
                Ok(sd) => sd,
                Err(st) => return st.as_raw(),
            };
            (
                oa.root(),
                oa.take_name().unwrap_or_default(),
                oa.attributes(),
                sd,
            )
        }
        None => (core::ptr::null_mut(), alloc::vec::Vec::new(), 0, None),
    };
    let body = if path.is_empty() {
        create(ty, body_size as usize)
    } else {
        create_named(ty, body_size as usize, super::super::leaf(&path))
    };
    let Some(body) = body else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `body` is a live freshly allocated OB object of type `ty`.
    unsafe { crate::process::win32::record_created_session(ty, body) };
    let Ok(pending) = crate::rt::try_box(PendingCreate {
        root,
        path,
        attributes,
        sd,
        probe_mode,
    }) else {
        // SAFETY: `body` was just created and not yet exposed to any caller.
        unsafe { dereference(body) };
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let hdr = header!(body);
    // SAFETY: fresh object owned exclusively by this call.
    unsafe { (*hdr).ObjectCreateInfo = alloc::boxed::Box::into_raw(pending).cast() };
    // SAFETY: caller guarantees `object` is writable.
    unsafe { object.write_unaligned(body.cast()) };
    STATUS_SUCCESS
}

/// [`ObInsertObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obinsertobject):
/// insert an object allocated by [`ObCreateObject`] into the namespace (if
/// named) and optionally open a handle to it. Always consumes the caller's
/// creation reference on `object`, as Windows does.
///
/// # Safety
/// `object` was returned by [`ObCreateObject`]; `new_object` and `handle` are
/// null or writable.
pub(crate) unsafe extern "C" fn ObInsertObject(
    object: *mut c_void,
    access_state: *mut c_void,
    desired_access: u32,
    object_pointer_bias: u32,
    new_object: *mut *mut c_void,
    handle: *mut nk_ntabi::ob::Handle,
) -> NTSTATUS {
    use nk_ntabi::ob::{OBJ_EXCLUSIVE, OBJ_INHERIT};
    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let body = object.cast::<u8>();
    // SAFETY: `object` is a live object from `ObCreateObject`; adopt the
    // creator's reference into `ObRef` so every exit path consumes it.
    let creator_ref = unsafe { ObRef::adopt(body) };
    let create_info_ptr = header!(body)
        .wrapping_byte_add(core::mem::offset_of!(OBJECT_HEADER, ObjectCreateInfo))
        .cast::<*mut c_void>();
    // SAFETY: `creator_ref` keeps `body` alive.
    let raw = unsafe { create_info_ptr.replace(core::ptr::null_mut()) };
    let pending = (!raw.is_null()).then(|| {
        // SAFETY: `raw` was boxed in `ObCreateObject` and uniquely claimed above.
        unsafe { alloc::boxed::Box::from_raw(raw.cast::<PendingCreate>()) }
    });
    let (root, path, attributes, sd, probe_mode) = match pending {
        Some(p) => (p.root, p.path, p.attributes, p.sd, p.probe_mode),
        None => (
            core::ptr::null_mut(),
            alloc::vec::Vec::new(),
            0,
            None,
            crate::syscall::capture::PreviousMode::Kernel,
        ),
    };
    let start = if path.is_empty() {
        None
    } else {
        // SAFETY: `probe_mode` was recorded from `ObCreateObject`'s validated `probe_mode`.
        let res = unsafe {
            super::super::resolve_namespace_root(
                nk_ntabi::ob::Handle::from_raw(root),
                false,
                &crate::syscall::capture::Requestor::from_mode(probe_mode),
            )
        };
        match res {
            Ok(s) => s,
            Err(st) => {
                if crate::debug::trace_miss() {
                    crate::debug::print(format_args!(
                        "ob-insert-err: resolve_root root={root:p} mode={} st={:#x}\n",
                        probe_mode.as_i8(),
                        st.as_raw().cast_unsigned()
                    ));
                }
                return st.as_raw();
            }
        }
    };
    if attributes & OBJ_EXCLUSIVE != 0 {
        // SAFETY: `body` is a fresh object not yet visible in the namespace.
        unsafe { set_exclusive(body, crate::process::process::current_process_seq()) };
    }
    let ty = creator_ref.object_type();
    let is_dir = core::ptr::eq(ty, &raw const DIRECTORY_TYPE);
    let parent = super::super::resolve_parent_dir_ref(start.as_ref(), &path, attributes, ty);
    let parent = match parent {
        Ok(parent) => parent,
        Err(st) => return st.as_raw(),
    };
    let mapping = ty.generic_mapping_copy();
    let sec_required = (ty.initializer().ObjectTypeFlags & SECURITY_REQUIRED) != 0;
    // SAFETY: `probe_mode` was validated when `ObCreateObject` captured `OBJECT_ATTRIBUTES`.
    let rq = unsafe { crate::syscall::capture::Requestor::from_mode(probe_mode) };
    let assigned_bytes = if path.is_empty() && sd.is_none() && !sec_required {
        None
    } else {
        match crate::security::assign_created_sd_from_copies(
            parent.as_ref(),
            sd.as_ref(),
            is_dir,
            &mapping,
            &rq,
        ) {
            Ok(Some(bytes)) => Some(bytes),
            Ok(None) => {
                if let Some(ref copies) = sd {
                    let parts = copies.parts();
                    let len = parts.relative_length();
                    let Ok(mut rel) = crate::rt::try_vec_with_capacity::<u8>(len) else {
                        return STATUS_INSUFFICIENT_RESOURCES;
                    };
                    rel.resize(len, 0);
                    if parts.write_relative(&mut rel).is_err() {
                        return STATUS_INVALID_SECURITY_DESCR;
                    }
                    Some(rel)
                } else {
                    None
                }
            }
            Err(st) => return st.as_raw(),
        }
    };
    drop(parent);
    if let Some(ref bytes) = assigned_bytes
        && !creator_ref.set_security(bytes)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Forward `ACCESS_STATE` remaining/previously-granted rights when provided,
    // and reject UserMode reserved access bits (`0x00E0_0000`) BEFORE
    // publishing the name in the namespace so a rejected insert never leaks a
    // permanent/unreachable namespace entry.
    let (eff_desired, prev_granted) = if !access_state.is_null() {
        let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
        let rem_ptr = as_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                RemainingDesiredAccess
            ))
            .cast::<u32>();
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        let remaining = unsafe { rem_ptr.read_unaligned() };
        let prev_ptr = as_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                PreviouslyGrantedAccess
            ))
            .cast::<u32>();
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        let prev = unsafe { prev_ptr.read_unaligned() };
        let d = if desired_access != 0 {
            desired_access
        } else {
            remaining
        };
        (d, prev)
    } else {
        (desired_access, 0)
    };
    if probe_mode.is_user() && (eff_desired & 0x00E0_0000) != 0 {
        return STATUS_ACCESS_DENIED;
    }

    let existing_ref: Option<ObRef> = if path.is_empty() {
        drop(start);
        None
    } else {
        // SAFETY: `creator_ref` keeps `body` alive; keep any `OBJ_OPENIF` match
        // name-pinned through access checking and handle insertion.
        let inserted = unsafe {
            super::super::insert_named_ref(start.as_ref(), &path, body, ty, attributes, probe_mode)
        };
        drop(start);
        match inserted {
            Ok(existing) => existing,
            Err(st) => {
                if crate::debug::trace_miss() {
                    crate::debug::print(format_args!(
                        "ob-insert-err: insert_named path=\"{}\" st={:#x}\n",
                        alloc::string::String::from_utf16_lossy(&path),
                        st.as_raw().cast_unsigned()
                    ));
                }
                return st.as_raw();
            }
        }
    };
    let (target_ref, existed) = match &existing_ref {
        Some(existing) => (existing, true),
        None => (&creator_ref, false),
    };
    let target = target_ref.raw_body();

    // Enforce SD / OBJ_EXCLUSIVE access check when `OBJ_OPENIF` opened an
    // existing object, and resolve generic rights for newly created handles.
    let granted = if existed {
        match target_ref.check_access_for_open(eff_desired, prev_granted, attributes, probe_mode) {
            Ok(g) => g,
            Err(st) => return st.as_raw(),
        }
    } else {
        ty.resolve_access(eff_desired) | prev_granted
    };
    if !access_state.is_null() {
        let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
        let prev_ptr = as_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                PreviouslyGrantedAccess
            ))
            .cast::<u32>();
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        unsafe { prev_ptr.write_unaligned(granted) };
        let rem_ptr = as_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                RemainingDesiredAccess
            ))
            .cast::<u32>();
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        unsafe { rem_ptr.write_unaligned(0) };
    }

    for _ in 0..object_pointer_bias {
        let _ = target_ref.clone().into_raw();
    }
    if !new_object.is_null() {
        // SAFETY: per the contract.
        unsafe { new_object.write_unaligned(target.cast()) };
    }
    if !handle.is_null() {
        let kernel_handle =
            super::super::handle::is_kernel_handle_open_raw(probe_mode.is_kernel(), attributes);
        let opened = target_ref.open_handle_with_reason(
            granted,
            crate::lib::object::handles::Attributes::inheritable(attributes & OBJ_INHERIT != 0)
                // SAFETY: caller supplied null or a live `ACCESS_STATE`.
                .with_audit_on_close(unsafe {
                    super::super::handle::generates_on_close(access_state)
                }),
            kernel_handle,
            u32::from(existed),
        );
        match opened {
            Ok(h) => {
                // SAFETY: per the contract.
                unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::from_u64(h)) };
            }
            Err(st) => {
                for _ in 0..object_pointer_bias {
                    // SAFETY: undo bias references taken above.
                    unsafe { dereference(target) };
                }
                if !new_object.is_null() {
                    // SAFETY: clear output pointer on failure.
                    unsafe { new_object.write_unaligned(core::ptr::null_mut()) };
                }
                if !existed && !path.is_empty() {
                    // Undo namespace publication of the newly inserted object
                    // via `make_temporary` so any concurrent lookup pin or
                    // open handle is respected.
                    creator_ref.make_temporary();
                }
                return st.as_raw();
            }
        }
    }
    drop(existing_ref);
    drop(creator_ref);
    if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

/// [`ObfDereferenceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obfdereferenceobject):
/// what `ObDereferenceObject` compiles to.
///
/// # Safety
/// `object` is an object the caller holds a reference to.
pub(crate) unsafe extern "C" fn ObfDereferenceObject(object: *mut c_void) -> isize {
    // SAFETY: per the contract.
    isize_from_i64(unsafe { dereference(object.cast()) })
}

/// [`ObfReferenceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obfreferenceobject):
/// what `ObReferenceObject` compiles to. Returns the count it made.
///
/// # Safety
/// `object` is an object the caller holds a reference to.
pub(crate) unsafe extern "C" fn ObfReferenceObject(object: *mut c_void) -> isize {
    let body = object.cast::<u8>();
    // SAFETY: per the contract.
    let count = unsafe { reference(body) };
    // SAFETY: `body` is a live OB object whose header was just referenced.
    unsafe { referenced(body, count) }
}

/// [`ObReferenceObjectByPointer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbypointer):
/// take a reference to an object the caller already has a pointer to,
/// if it is of the type named. Per Microsoft's documentation: an object
/// of another type returns `STATUS_OBJECT_TYPE_MISMATCH` for either mode,
/// and a null `object_type` is accepted only for `KernelMode`. Desired
/// access is ignored for kernel callers.
///
/// # Safety
/// `object` is an object the caller holds a reference to; `object_type`
/// is null or what an exported type variable holds.
pub(crate) unsafe extern "C" fn ObReferenceObjectByPointer(
    object: *mut c_void,
    _desired_access: u32,
    object_type: *const ObjectType,
    access_mode: i8,
) -> nk_ntabi::status::NTSTATUS {
    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let acceptable = if object_type.is_null() {
        access_mode == nk_ntabi::io::KERNEL_MODE
    } else {
        // SAFETY: caller guarantees `object` is a live referenced OB object.
        core::ptr::eq(unsafe { type_of(object.cast()) }, object_type)
    };
    if !acceptable {
        return nk_ntabi::status::STATUS_OBJECT_TYPE_MISMATCH;
    }
    let body = object.cast::<u8>();
    // SAFETY: caller guarantees `object` is a live referenced OB object.
    let count = unsafe { reference(body) };
    // SAFETY: `body` is a live OB object whose header was just referenced.
    unsafe { referenced(body, count) };
    nk_ntabi::status::STATUS_SUCCESS
}

/// [`ObfReferenceObjectWithTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obfreferenceobjectwithtag).
/// The tag names the reference for
/// [object reference tracing](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/object-reference-tracing-with-tags),
/// which NK does not do, as Windows does not unless it is turned on:
/// the count is the one count.
///
/// # Safety
/// As [`ObfReferenceObject`].
pub(crate) unsafe extern "C" fn ObfReferenceObjectWithTag(object: *mut c_void, _tag: u32) -> isize {
    let body = object.cast::<u8>();
    // SAFETY: per the contract.
    let count = unsafe { reference(body) };
    // SAFETY: `body` is a live OB object whose header was just referenced.
    unsafe { referenced(body, count) }
}

/// [`ObfDereferenceObjectWithTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obfdereferenceobjectwithtag):
/// as [`ObfDereferenceObject`]; the tag, as in
/// [`ObfReferenceObjectWithTag`], changes nothing.
///
/// # Safety
/// `object` is an object the caller holds a reference to.
pub(crate) unsafe extern "C" fn ObfDereferenceObjectWithTag(
    object: *mut c_void,
    _tag: u32,
) -> isize {
    // SAFETY: per the contract.
    isize_from_i64(unsafe { dereference(object.cast()) })
}

/// [`ObDereferenceObjectDeferDelete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obdereferenceobjectdeferdelete):
/// drop a reference, deferring deletion to the `PASSIVE_LEVEL` object-reaper
/// worker whenever this drops the final reference.
///
/// # Safety
/// `object` is a live object the caller holds a reference to.
pub(crate) unsafe extern "C" fn ObDereferenceObjectDeferDelete(object: *mut c_void) {
    let body: *mut u8 = object.cast();
    // SAFETY: per the contract.
    let left = unsafe { pointer_count(body) }.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: nothing refers to the object any more; defer its deletion.
        unsafe { defer(body) };
    } else if left < 0 {
        // SAFETY: `body` is an OB object whose header we just read.
        let ty_name = alloc::string::String::from_utf16_lossy(unsafe { type_of(body).name() });
        crate::debug::bugcheck(format_args!(
            "0x00000018 REFERENCE_BY_POINTER: an object was dereferenced more often than referenced \
             (type={ty_name} body={body:#p} left={left})"
        ));
    }
}
