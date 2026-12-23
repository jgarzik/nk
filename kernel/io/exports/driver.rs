//! WDK driver DDI exports extracted from `kernel/io/driver.rs`.

#![allow(non_snake_case)]

use super::super::driver::*;
use super::super::{device, irp};
use crate::kcore::irql;
use crate::kcore::seh::{self, DriverCall, DriverFn, Guard};
use crate::loader::{self};
use crate::memory::pool;
use crate::object;
use crate::object::object::ObRef;
use alloc::vec::Vec;
use core::ffi::c_void;

/// [`IoCreateDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/):
/// create a driver object (named `driver_name` or an anonymous `\Driver\<id>`)
/// and invoke `initialization_function(driver_object, null)`.
///
/// # Safety
/// `driver_name` is null or a readable `UNICODE_STRING`; `initialization_function`
/// is a valid `DRIVER_INITIALIZE` function pointer.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateDriver(
    driver_name: *const UNICODE_STRING,
    initialization_function: Option<DRIVER_INITIALIZE>,
) -> NTSTATUS {
    let Some(init_fn) = initialization_function else {
        return STATUS_INVALID_PARAMETER;
    };
    let name_str = if !driver_name.is_null() {
        // SAFETY: per the contract.
        let units = unsafe { crate::rtl::copy_unicode(driver_name) };
        alloc::string::String::from_utf16_lossy(&units)
    } else {
        let id = ANON_DRIVER_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        alloc::format!("\\Driver\\{id:08X}")
    };
    let (wide_name, service_off) = {
        let (prefix, leaf) = if let Some(rest) = name_str.strip_prefix("\\Driver\\") {
            ("\\Driver\\", rest)
        } else if let Some(pos) = name_str.rfind('\\') {
            (&name_str[..=pos], &name_str[pos + 1..])
        } else {
            ("\\Driver\\", name_str.as_str())
        };
        (wide(prefix, leaf), prefix.encode_utf16().count())
    };
    // Drop `name_str` before the SEH-guarded init call so an unwinding
    // `initialization_function` cannot leak its heap buffer.
    drop(name_str);
    let Some(name_strings) = alloc_driver_name_strings(&wide_name, service_off) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let path = &wide_name[..wide_name.len() - 1];
    let Some(body) =
        object::object::create_named(&object::object::DRIVER_TYPE, size, object::leaf(path))
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: freshly created `DRIVER_TYPE` object; `held` owns the creator ref.
    let held = unsafe { ObRef::<DRIVER_OBJECT>::adopt_typed(body.cast()) };
    let object = held.as_ptr();
    // SAFETY: newly created named `DRIVER_TYPE` object.
    let named = unsafe { object::insert(path, body) };
    if !nt_success(named) {
        drop(held);
        return named;
    }
    let (driver_us, service_us) = name_strings.into_strings();
    let extension = object.wrapping_add(1).cast::<DRIVER_EXTENSION>();
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).DriverObject = object };
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).ServiceKeyName = service_us };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).Type = IO_TYPE_DRIVER };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).Size = DRIVER_OBJECT_SIZE };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverExtension = extension };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverInit = DriverFn::some(init_fn) };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverName = driver_us };
    let default_dispatch: [DriverFn<DRIVER_DISPATCH>; IRP_MJ_MAXIMUM_FUNCTION + 1] =
        [DriverFn::some(irp::invalid_device_request); IRP_MJ_MAXIMUM_FUNCTION + 1];
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).MajorFunction = default_dispatch };
    {
        let mut drivers = DRIVERS.lock();
        drivers.reserve_exact(1);
        drivers.push(Record {
            object: held,
            has_image: false,
            image_base: 0,
            image_shared: false,
            _driver_name: wide_name,
            _registry_path: Vec::new(),
            ready: false,
            unloading: false,
            active_completions: 0,
        });
    }
    struct CreateDriverCleanup {
        object: *mut DRIVER_OBJECT,
        committed: core::cell::Cell<bool>,
    }
    impl Drop for CreateDriverCleanup {
        fn drop(&mut self) {
            if self.committed.get() {
                return;
            }
            let removed = {
                let mut drivers = DRIVERS.lock();
                drivers
                    .iter()
                    .position(|r| r.object.as_ptr() == self.object)
                    .map(|pos| {
                        let rec = drivers.swap_remove(pos);
                        drivers.shrink_to_fit();
                        rec
                    })
            };
            let Some(rec) = removed else {
                return;
            };
            // SAFETY: `rec.object` holds the live creator reference; drain any queued reinit entries.
            unsafe { drain_reinitialize(rec.object.as_ptr()) };
            // SAFETY: `rec.object` holds the live creator reference.
            let leftover = !unsafe { (*rec.object.as_ptr()).DeviceObject }.is_null();
            if leftover {
                crate::debug::verify(format_args!(
                    "IoCreateDriver: init failed or unwound and left device objects behind"
                ));
            }
            release_driver_object(rec.object);
        }
    }
    let init = DriverFn::some(init_fn);
    seh::drop_on_unwind(
        CreateDriverCleanup {
            object,
            committed: core::cell::Cell::new(false),
        },
        |cleanup| {
            // SAFETY: SEH-guarded invocation of caller-provided
            // `InitializationFunction(object, null)`; `CreateDriverCleanup`
            // removes the `DRIVERS` record and object reference on failure or
            // SEH unwind.
            let status = unsafe { init.call((object, core::ptr::null_mut()), &Guard::Nothing) }
                .unwrap_or(STATUS_INVALID_PARAMETER);
            if nt_success(status) {
                let mut drivers = DRIVERS.lock();
                if let Some(rec) = drivers.iter_mut().find(|r| r.object.as_ptr() == object) {
                    rec.ready = true;
                }
                cleanup.committed.set(true);
            }
            status
        },
    )
}

/// `IoDeleteDriver` (undocumented WDM counterpart of [`IoCreateDriver`]):
/// unregister a driver object created without a PE image and drop its reference.
///
/// # Safety
/// `driver_object` is a live `DRIVER_OBJECT` whose devices have been deleted.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoDeleteDriver(driver_object: *mut DRIVER_OBJECT) {
    if driver_object.is_null() {
        return;
    }
    let removed = {
        let mut drivers = DRIVERS.lock();
        drivers
            .iter()
            .position(|r| r.object.as_ptr() == driver_object && !r.has_image)
            .map(|i| {
                let rec = drivers.swap_remove(i);
                drivers.shrink_to_fit();
                rec
            })
    };
    if let Some(rec) = removed {
        release_driver_object(rec.object);
    }
}

/// [`IoOpenDriverRegistryKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendriverregistrykey):
/// open (creating if absent) the driver-specific registry key (`Parameters` or
/// persistent state) beneath the service key of `driver_object`.
///
/// # Safety
/// `driver_object` is a live driver object; `driver_reg_key` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoOpenDriverRegistryKey(
    driver_object: *mut DRIVER_OBJECT,
    reg_key_type: u32,
    desired_access: u32,
    flags: u32,
    driver_reg_key: *mut nk_ntabi::ob::Handle,
) -> NTSTATUS {
    irql::expect_passive("IoOpenDriverRegistryKey");
    if driver_object.is_null() || driver_reg_key.is_null() || flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    unsafe { driver_reg_key.write_unaligned(nk_ntabi::ob::Handle::NULL) };
    let suffix = match reg_key_type {
        DRIVER_REGKEY_PARAMETERS => "\\Parameters",
        DRIVER_REGKEY_PERSISTENT_STATE => "\\Parameters\\PersistentState",
        DRIVER_REGKEY_SHARED_PERSISTENT_STATE => "\\Parameters\\SharedPersistentState",
        _ => return STATUS_INVALID_PARAMETER,
    };
    let base_path = {
        let drivers = DRIVERS.lock();
        drivers
            .iter()
            .find(|r| r.object.as_ptr() == driver_object)
            .map(|r| r._registry_path.clone())
    };
    let Some(mut path) = base_path.filter(|p| p.len() > 1) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    // Drop trailing NUL before appending suffix.
    if path.last() == Some(&0) {
        path.pop();
    }
    path.extend(suffix.encode_utf16());
    match crate::registry::open_or_create_kernel_key(true, &path, desired_access) {
        Ok(h) => {
            // SAFETY: `driver_reg_key` is writable per contract.
            unsafe { driver_reg_key.write(h) };
            STATUS_SUCCESS
        }
        Err(st) => st.as_raw(),
    }
}

/// [`IoQueryFullDriverPath`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioqueryfulldriverpath):
/// allocate a pool-backed counted Unicode string containing the full image
/// path (`\SystemRoot\System32\drivers\<file>`) of `driver_object`. The
/// caller frees `full_path_information->Buffer` with `ExFreePool`.
///
/// # Safety
/// `driver_object` is a live driver object; `full_path_information` is
/// writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoQueryFullDriverPath(
    driver_object: *mut DRIVER_OBJECT,
    full_path_information: *mut UNICODE_STRING,
) -> NTSTATUS {
    irql::expect_passive("IoQueryFullDriverPath");
    if driver_object.is_null() || full_path_information.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    unsafe {
        full_path_information.write_unaligned(UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        });
    }
    let start_slot = driver_object
        .wrapping_byte_add(core::mem::offset_of!(DRIVER_OBJECT, DriverStart))
        .cast::<PVOID>();
    // SAFETY: caller guarantees `driver_object` is a live `DRIVER_OBJECT`.
    let start = unsafe { start_slot.read() } as u64;
    let Some(module) = (start != 0)
        .then(|| loader::module_containing(start))
        .flatten()
    else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let Ok(file_name) = core::str::from_utf8(module.name()) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    const PREFIX: &str = "\\SystemRoot\\System32\\drivers\\";
    let units: Vec<u16> = PREFIX
        .encode_utf16()
        .chain(file_name.encode_utf16())
        .chain([0])
        .collect();
    let bytes = units.len() * 2;
    let Ok(max_len) = u16::try_from(bytes) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc(bytes, TAG_EXTENSION) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `block` is a fresh pool allocation of `bytes` bytes and does not overlap `units`.
    unsafe {
        block
            .as_mut_ptr()
            .copy_from_nonoverlapping(units.as_ptr().cast(), bytes)
    };
    let out_us = UNICODE_STRING {
        Length: max_len - 2,
        MaximumLength: max_len,
        Buffer: block.into_raw().cast(),
    };
    // SAFETY: caller guarantees `full_path_information` is writable.
    unsafe { full_path_information.write_unaligned(out_us) };
    STATUS_SUCCESS
}

/// [`IoAllocateDriverObjectExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocatedriverobjectextension):
/// give a driver object `size` zeroed bytes that the driver finds again
/// by `id`, and that go when the driver object does. A second
/// extension by the same `id` is refused
/// (`STATUS_OBJECT_NAME_COLLISION`).
///
/// # Safety
/// `driver` is a live driver object with its extension; `extension` is
/// writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoAllocateDriverObjectExtension(
    driver: *mut DRIVER_OBJECT,
    id: *mut c_void,
    size: u32,
    extension: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `extension` is writable.
    unsafe { extension.write(core::ptr::null_mut()) };
    if size > MAXIMUM_DRIVER_OBJECT_EXTENSION {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let total = size_of::<IO_CLIENT_EXTENSION>() + size as usize;
    let Ok(mut new_block) = pool::PoolBlock::try_alloc_zeroed(total, TAG_EXTENSION) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let new = new_block.as_mut_ptr().cast::<IO_CLIENT_EXTENSION>();
    // SAFETY: `new` is a fresh zeroed `IO_CLIENT_EXTENSION` pool allocation.
    unsafe { (*new).ClientIdentificationAddress = id };
    let taken = {
        let _database = device::database();
        // SAFETY: caller guarantees `driver` is a live `DRIVER_OBJECT` with its extension.
        let drv_ext = unsafe { (*driver).DriverExtension };
        let head = drv_ext
            .wrapping_byte_add(core::mem::offset_of!(
                DRIVER_EXTENSION,
                ClientDriverExtension
            ))
            .cast::<*mut IO_CLIENT_EXTENSION>();
        // SAFETY: `head` points to `ClientDriverExtension` guarded by `_database`.
        let first = unsafe { head.read() };
        let mut other = first;
        while !other.is_null() {
            // SAFETY: every node on `ClientDriverExtension` is live under `_database`.
            let other_id = unsafe { (*other).ClientIdentificationAddress };
            if other_id == id {
                break;
            }
            // SAFETY: every node on `ClientDriverExtension` is live under `_database`.
            other = unsafe { (*other).NextExtension };
        }
        if other.is_null() {
            // SAFETY: `new` is uniquely owned until published below.
            unsafe { (*new).NextExtension = first };
            // SAFETY: `head` is guarded by `_database`.
            unsafe { head.write(new) };
        }
        !other.is_null()
    };
    if taken {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    let _ = new_block.into_raw();
    let payload = new.wrapping_add(1).cast();
    // SAFETY: caller guarantees `extension` is writable.
    unsafe { extension.write(payload) };
    STATUS_SUCCESS
}

/// [`IoGetDriverObjectExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverobjectextension):
/// the extension the driver allocated by `id`, or null.
///
/// # Safety
/// `driver` is a live driver object with its extension.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoGetDriverObjectExtension(
    driver: *mut DRIVER_OBJECT,
    id: *mut c_void,
) -> *mut c_void {
    let _database = device::database();
    // SAFETY: caller guarantees `driver` is a live `DRIVER_OBJECT` with its extension.
    let drv_ext = unsafe { (*driver).DriverExtension };
    // SAFETY: `drv_ext` is live and `ClientDriverExtension` is guarded by `_database`.
    let mut found = unsafe { (*drv_ext).ClientDriverExtension };
    while !found.is_null() {
        // SAFETY: every node on `ClientDriverExtension` stays live until the driver object is deleted.
        let found_id = unsafe { (*found).ClientIdentificationAddress };
        if found_id == id {
            break;
        }
        // SAFETY: every node on `ClientDriverExtension` stays live under `_database`.
        found = unsafe { (*found).NextExtension };
    }
    if found.is_null() {
        core::ptr::null_mut()
    } else {
        found.wrapping_add(1).cast()
    }
}

/// [`IoRegisterBootDriverReinitialization`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioregisterbootdriverreinitialization):
/// have `routine` called, with `context`, after every boot driver's
/// entry point has run and the devices they serve have been started. A
/// routine may register again from within itself, to be called once
/// more. Registered after the queue has been run, it is not called.
///
/// # Safety
/// `driver` is a live driver object; `routine` is a
/// `DRIVER_REINITIALIZE` routine of that driver.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoRegisterBootDriverReinitialization(
    driver: *mut DRIVER_OBJECT,
    routine: usize,
    context: usize,
) {
    // SAFETY: per the contract.
    unsafe { register_reinitialize(driver, routine, context, true) }
}

/// [`IoRegisterDriverReinitialization`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioregisterdriverreinitialization):
/// have `routine` called, with `context`, at the next of the points
/// [`reinitialize_drivers`] names. A routine that registers again from
/// within itself is called again at the point after.
///
/// # Safety
/// `driver` is a live driver object; `routine` is a
/// `DRIVER_REINITIALIZE` routine of that driver.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoRegisterDriverReinitialization(
    driver: *mut DRIVER_OBJECT,
    routine: usize,
    context: usize,
) {
    // SAFETY: per the contract.
    unsafe { register_reinitialize(driver, routine, context, false) }
}
