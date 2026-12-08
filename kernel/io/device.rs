//! Device objects: `IoCreateDevice`, `IoDeleteDevice`.
//!
//! A device is an object-manager object, so a handle can be opened to
//! it. It has two counts, as on Windows: `ReferenceCount` in the device
//! itself (open files, work items on their way), which decides when a
//! deleted device stops being one, and the object's pointer count,
//! which decides when its memory goes. `IoCreateDevice` holds one
//! pointer reference; the device gives it up when it is deleted and
//! unreferenced.
//!
//! Devices are stacked: `IoAttachDeviceToDeviceStack` puts one on top
//! of another's stack, and a request for any device of a stack is sent
//! to the top ([`top`]). The chain up is `AttachedDevice`, the chain
//! down the extension's `AttachedTo`, as on Windows, and both belong to
//! the database lock.
//!
//! `DeviceObjectExtension` points to a `DEVOBJ_EXTENSION` laid out as
//! Windows', behind the driver's own extension in the device's block.
//! What the I/O manager keeps about a device is kept there, in the
//! fields Windows keeps it in.

#![allow(non_snake_case)]

use crate::kcore::seh::{self, Guard};
use crate::kcore::{Rank, SpinLock};
use crate::memory::pool;
use crate::{debug, kcore, object, rtl};
use core::marker::PhantomData;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// Buffering policy selected by `DEVICE_OBJECT.Flags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IoMethod {
    Buffered,
    Direct,
    Neither,
}

/// Non-`Copy` role-typed view of a live `DEVOBJ_EXTENSION`.
///
/// # Invariants
/// `raw` points to a live `DEVOBJ_EXTENSION` owned by a live `DEVICE_OBJECT`
/// valid for `'a`. Field accesses use raw pointers or atomics and never form
/// `&DEVOBJ_EXTENSION`/`&mut DEVOBJ_EXTENSION`.
pub(crate) struct DevExtPtr<'a> {
    raw: NonNull<DEVOBJ_EXTENSION>,
    _scope: PhantomData<&'a ()>,
}

impl<'a> DevExtPtr<'a> {
    pub(crate) fn start_io_count(&self) -> &'a core::sync::atomic::AtomicI32 {
        // SAFETY: `self.raw` is live for `'a` and `StartIoCount` is atomic.
        unsafe { &(*self.raw.as_ptr()).StartIoCount }
    }

    pub(crate) fn start_io_flags(&self) -> &'a core::sync::atomic::AtomicU32 {
        // SAFETY: `self.raw` is live for `'a` and `StartIoFlags` is atomic.
        unsafe { &(*self.raw.as_ptr()).StartIoFlags }
    }

    /// Assign `DEVOBJ_EXTENSION.Vpb`.
    ///
    /// # Safety
    /// Caller holds the VPB lock and `vpb` is null or a live `VPB`.
    pub(crate) unsafe fn set_vpb(&self, vpb: *mut VPB) {
        // SAFETY: `self.raw` is live; caller holds the VPB lock.
        unsafe { (&raw mut (*self.raw.as_ptr()).Vpb).write(vpb.cast()) }
    }
}

/// Non-`Copy` role-typed view of a live `DEVICE_OBJECT`.
///
/// # Invariants
/// `raw` points to a live, properly aligned `DEVICE_OBJECT` valid for `'a`.
/// Never forms `&DEVICE_OBJECT`/`&mut DEVICE_OBJECT`; `Flags` is accessed
/// atomically.
pub(crate) struct DevPtr<'a> {
    raw: NonNull<DEVICE_OBJECT>,
    _scope: PhantomData<&'a ()>,
}

impl<'a> DevPtr<'a> {
    /// Wrap a non-null live `DEVICE_OBJECT` pointer (bugchecks on null).
    ///
    /// # Safety
    /// `raw` must point to a live `DEVICE_OBJECT` valid for `'a`.
    pub(crate) unsafe fn from_raw(raw: *mut DEVICE_OBJECT) -> Self {
        let Some(ptr) = NonNull::new(raw) else {
            debug::bugcheck(format_args!("DevPtr::from_raw: null DEVICE_OBJECT"));
        };
        Self {
            raw: ptr,
            _scope: PhantomData,
        }
    }

    /// Wrap a nullable live `DEVICE_OBJECT` pointer.
    ///
    /// # Safety
    /// `raw` must be null or point to a live `DEVICE_OBJECT` valid for `'a`.
    pub(crate) unsafe fn try_from_raw(raw: *mut DEVICE_OBJECT) -> Option<Self> {
        NonNull::new(raw).map(|ptr| Self {
            raw: ptr,
            _scope: PhantomData,
        })
    }

    /// Safe view from a referenced `ObRef<DEVICE_OBJECT>`.
    pub(crate) fn from_ref(dev: &'a object::object::ObRef<DEVICE_OBJECT>) -> Self {
        let Some(ptr) = NonNull::new(dev.as_ptr()) else {
            debug::bugcheck(format_args!("DevPtr::from_ref: null ObRef<DEVICE_OBJECT>"));
        };
        Self {
            raw: ptr,
            _scope: PhantomData,
        }
    }

    pub(crate) fn as_ptr(&self) -> *mut DEVICE_OBJECT {
        self.raw.as_ptr()
    }

    pub(crate) fn flags(&self) -> u32 {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT`; `Flags` is atomic.
        unsafe { (*self.raw.as_ptr()).Flags.load(Ordering::Acquire) }
    }

    pub(crate) fn or_flags(&self, bits: u32) {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT`; `Flags` is atomic.
        unsafe { (*self.raw.as_ptr()).Flags.fetch_or(bits, Ordering::AcqRel) };
    }

    pub(crate) fn clear_flags(&self, bits: u32) {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT`; `Flags` is atomic.
        unsafe {
            (*self.raw.as_ptr())
                .Flags
                .fetch_and(!bits, Ordering::AcqRel)
        };
    }

    pub(crate) fn io_method(&self) -> IoMethod {
        let f = self.flags();
        if f & DO_BUFFERED_IO != 0 {
            IoMethod::Buffered
        } else if f & DO_DIRECT_IO != 0 {
            IoMethod::Direct
        } else {
            IoMethod::Neither
        }
    }

    pub(crate) fn stack_size(&self) -> i8 {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw const (*self.raw.as_ptr()).StackSize).read() }
    }

    pub(crate) fn set_stack_size(&self, size: i8) {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw mut (*self.raw.as_ptr()).StackSize).write(size) }
    }

    pub(crate) fn device_type(&self) -> u32 {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw const (*self.raw.as_ptr()).DeviceType).read() }
    }

    pub(crate) fn characteristics(&self) -> u32 {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw const (*self.raw.as_ptr()).Characteristics).read() }
    }

    pub(crate) fn sector_size(&self) -> u16 {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw const (*self.raw.as_ptr()).SectorSize).read() }
    }

    pub(crate) fn set_sector_size(&self, size: u16) {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw mut (*self.raw.as_ptr()).SectorSize).write(size) }
    }

    pub(crate) fn alignment_requirement(&self) -> u32 {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw const (*self.raw.as_ptr()).AlignmentRequirement).read() }
    }

    pub(crate) fn set_alignment_requirement(&self, align: u32) {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw mut (*self.raw.as_ptr()).AlignmentRequirement).write(align) }
    }

    pub(crate) fn driver_object(&self) -> *mut DRIVER_OBJECT {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw const (*self.raw.as_ptr()).DriverObject).read() }
    }

    pub(crate) fn device_extension(&self) -> *mut core::ffi::c_void {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw const (*self.raw.as_ptr()).DeviceExtension).read() }
    }

    pub(crate) fn vpb(&self) -> *mut VPB {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw const (*self.raw.as_ptr()).Vpb).read().cast() }
    }

    /// Assign `DEVICE_OBJECT.Vpb`.
    ///
    /// # Safety
    /// Caller holds the VPB lock and `vpb` is null or a live `VPB`.
    pub(crate) unsafe fn set_vpb(&self, vpb: *mut VPB) {
        // SAFETY: `self.raw` is live; caller holds the VPB lock.
        unsafe { (&raw mut (*self.raw.as_ptr()).Vpb).write(vpb.cast()) }
    }

    pub(crate) fn device_lock_ptr(&self) -> *mut KEVENT {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { &raw mut (*self.raw.as_ptr()).DeviceLock }
    }

    pub(crate) fn current_irp(&self) -> *mut IRP {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw const (*self.raw.as_ptr()).CurrentIrp).read() }
    }

    pub(crate) fn clear_current_irp(&self) {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw mut (*self.raw.as_ptr()).CurrentIrp).write(core::ptr::null_mut()) }
    }

    /// Assign `DEVICE_OBJECT.CurrentIrp`.
    ///
    /// # Safety
    /// Caller holds the cancel spin lock or StartIo serialization.
    pub(crate) unsafe fn set_current_irp(&self, irp: *mut IRP) {
        // SAFETY: `self.raw` is live; caller holds StartIo/cancel lock.
        unsafe { (&raw mut (*self.raw.as_ptr()).CurrentIrp).write(irp) }
    }

    pub(crate) fn device_queue_ptr(&self) -> *mut KDEVICE_QUEUE {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { &raw mut (*self.raw.as_ptr()).DeviceQueue }
    }

    pub(crate) fn queue_wait_entry_ptr(&self) -> *mut KDEVICE_QUEUE_ENTRY {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { (&raw mut (*self.raw.as_ptr()).Queue.WaitQueueEntry).cast() }
    }

    pub(crate) fn queue_callback(&self) -> (usize, *mut core::ffi::c_void) {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe {
            let q = &raw const (*self.raw.as_ptr()).Queue;
            (
                (&raw const (*q).DeviceRoutine).read().addr(),
                (&raw const (*q).DeviceContext).read(),
            )
        }
    }

    /// Record controller callback and opaque context in `DEVICE_OBJECT.Queue`.
    ///
    /// # Safety
    /// `routine_addr` is a valid `DRIVER_CONTROL` entry point and `context`
    /// stays valid until the callback runs.
    pub(crate) unsafe fn set_queue_callback(
        &self,
        routine_addr: usize,
        context: *mut core::ffi::c_void,
    ) {
        // SAFETY: `self.raw` is live; caller guarantees callback and context validity.
        unsafe {
            let q = &raw mut (*self.raw.as_ptr()).Queue;
            (&raw mut (*q).DeviceRoutine)
                .write(core::ptr::with_exposed_provenance_mut(routine_addr));
            (&raw mut (*q).DeviceContext).write(context);
        }
    }

    pub(crate) fn extension(&self) -> Option<DevExtPtr<'a>> {
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        let ext = unsafe { (&raw const (*self.raw.as_ptr()).DeviceObjectExtension).read() };
        NonNull::new(ext).map(|raw| DevExtPtr {
            raw,
            _scope: PhantomData,
        })
    }
}

/// `KDEVICE_QUEUE.Type` (`DeviceQueueObject`).
const DEVICE_QUEUE_OBJECT: i16 = 0x14;
/// Pool tag of a volume parameter block, as Windows spells it.
const VPB_TAG: u32 = u32::from_le_bytes(*b"Vpb ");
/// The object's `Size` field is 16 bits.
const MAX_EXTENSION: u32 = 0xFFFF - size_of::<DEVICE_OBJECT>() as u32;

/// Stop if `device` is not a device object: a driver passed garbage.
///
/// # Safety
/// `device` must be readable for two bytes.
pub(crate) unsafe fn check(device: *mut DEVICE_OBJECT, caller: &str) {
    // SAFETY: per the contract.
    if device.is_null() || unsafe { (*device).Type } != IO_TYPE_DEVICE {
        debug::bugcheck(format_args!("{caller}: {device:p} is not a device object"));
    }
}

/// `FILE_AUTOGENERATED_DEVICE_NAME`: the caller passes no name and the
/// I/O manager makes one up. Bus drivers ask for it for the physical
/// device objects they report.
const FILE_AUTOGENERATED_DEVICE_NAME: u32 = 0x80;

/// NK-private `DEVOBJ_EXTENSION.ExtensionFlags` bit recording that
/// `IoCreateDevice` took an OB pointer reference on `(*device).DriverObject`,
/// released in [`deleted`].
const DOE_NK_DRIVER_REF: u32 = 0x8000_0000;

/// The number the next device named by the I/O manager gets.
// ATOMIC(stat): monotonic counter for autogenerated device object names
static AUTOGENERATED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

/// Create a new `DEVICE_OBJECT` owned by `driver` with optional UTF-16 `name`.
///
/// # Safety
/// `driver` must be a live `DRIVER_OBJECT` from this kernel.
pub(crate) unsafe fn create_device(
    driver: *mut DRIVER_OBJECT,
    extension_size: u32,
    name: &[u16],
    device_type: u32,
    characteristics: u32,
    exclusive: bool,
) -> Result<*mut DEVICE_OBJECT, NTSTATUS> {
    if extension_size > MAX_EXTENSION {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // Device object, then the driver's extension, then the I/O manager's
    // (`DEVOBJ_EXTENSION`), in one block and nothing after, as on Windows.
    let ext = (extension_size as usize).next_multiple_of(16);
    let total = size_of::<DEVICE_OBJECT>() + ext + size_of::<DEVOBJ_EXTENSION>();
    let owned_name;
    let effective_name: &[u16] =
        if name.is_empty() && characteristics & FILE_AUTOGENERATED_DEVICE_NAME != 0 {
            // The I/O manager names the device: `\Device\` and eight
            // digits of a number no other device was given, as on Windows.
            let number = AUTOGENERATED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            owned_name = alloc::format!("\\Device\\{number:08x}")
                .encode_utf16()
                .collect::<alloc::vec::Vec<u16>>();
            &owned_name
        } else {
            name
        };
    // Pre-allocate VPB and default SD before creating the `DEVICE_OBJECT` so
    // an OOM on either never leaks or tears down a half-initialized device.
    let vpb = if device_type_has_vpb(device_type) {
        let vpb = pool::alloc_zeroed(size_of::<VPB>(), VPB_TAG).cast::<VPB>();
        if vpb.is_null() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        vpb
    } else {
        core::ptr::null_mut()
    };
    let Some(default_sd) = crate::security::default_device_sd() else {
        if !vpb.is_null() {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(vpb.cast()) }.ok();
        }
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    // A device with a name is an object with a name: `\Device\Null` is
    // `Null` in the directory `\Device`.
    let created = if effective_name.is_empty() {
        object::object::create(&object::object::DEVICE_TYPE, total)
    } else {
        object::object::create_named(
            &object::object::DEVICE_TYPE,
            total,
            object::leaf(effective_name),
        )
    };
    let Some(body) = created else {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { pool::free(default_sd) }.ok();
        if !vpb.is_null() {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(vpb.cast()) }.ok();
        }
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let device = body.cast::<DEVICE_OBJECT>();
    if !vpb.is_null() {
        // SAFETY: a fresh block of a VPB's size, and the fresh device;
        // the block is the device's from here, freed with it
        // (`deleted`).
        unsafe {
            (*vpb).Type = IO_TYPE_VPB;
            (*vpb).Size = size_of::<VPB>() as i16;
            (*vpb).RealDevice = device;
            (*device).Vpb = vpb.cast();
        }
    }
    // SAFETY: `device` is a fresh, zeroed, exclusively owned block of
    // `total` bytes, 16-byte aligned as the pool guarantees; `driver` is live.
    unsafe {
        (*device).SecurityDescriptor = default_sd.cast();
        let extra = device
            .cast::<u8>()
            .add(size_of::<DEVICE_OBJECT>() + ext)
            .cast::<DEVOBJ_EXTENSION>();
        // Windows leaves `Size` zero.
        (*extra).Type = IO_TYPE_DEVICE_OBJECT_EXTENSION;
        (*extra).DeviceObject = device;

        (*device).Type = IO_TYPE_DEVICE;
        (*device).Size = (size_of::<DEVICE_OBJECT>() as u32 + extension_size) as u16;
        (*device).DriverObject = driver;
        // Hold an OB pointer reference on `DRIVER_OBJECT` for the
        // entire lifetime of this `DEVICE_OBJECT` (released in `device::deleted`),
        // matching Windows so live/pending-delete devices keep the driver object
        // and its PE image mapped until `IRP_MJ_CLOSE` finishes.
        if object::object::is_object_of_type(driver.cast(), &object::object::DRIVER_TYPE) {
            object::object::reference(driver.cast());
            (*extra).ExtensionFlags |= DOE_NK_DRIVER_REF;
        }
        (*device).DeviceType = device_type;
        (*device).Characteristics = characteristics;
        (*device).StackSize = 1;
        (*device).DeviceObjectExtension = extra;
        if extension_size != 0 {
            (*device).DeviceExtension = device.add(1).cast();
        }
        // Cleared by the I/O manager once the driver's entry returns.
        (*device).Flags.store(
            DO_DEVICE_INITIALIZING | if exclusive { DO_EXCLUSIVE } else { 0 },
            core::sync::atomic::Ordering::Relaxed,
        );
        kcore::wait::init_event_raw(
            &raw mut (*device).DeviceLock,
            crate::kcore::EventKind::Synchronization,
            true,
        );
        let queue = &raw mut (*device).DeviceQueue;
        (*queue).Type = DEVICE_QUEUE_OBJECT;
        (*queue).Size = size_of::<KDEVICE_QUEUE>() as i16;
        (*queue).DeviceListHead.Flink = &raw mut (*queue).DeviceListHead;
        (*queue).DeviceListHead.Blink = &raw mut (*queue).DeviceListHead;

        if !effective_name.is_empty() {
            let status = object::insert(effective_name, body);
            if !nt_success(status) {
                object::object::dereference(body);
                return Err(status);
            }
            set_device_flags(device, DO_DEVICE_HAS_NAME);
        }
        // Newest device first, as on Windows. The list belongs to the
        // database lock: devices are deleted, and others created, at the
        // same time.
        {
            let _database = DATABASE.lock();
            (*device).NextDevice = (*driver).DeviceObject;
            (*driver).DeviceObject = device;
        }
    }
    Ok(device)
}

/// `IoCreateDevice`.
///
/// # Safety
/// `driver` must be a driver object from this kernel, `name` null or a
/// valid counted string, and `device_out` writable.
pub(crate) unsafe extern "C" fn IoCreateDevice(
    driver: *mut DRIVER_OBJECT,
    extension_size: u32,
    name: *const UNICODE_STRING,
    device_type: u32,
    characteristics: u32,
    exclusive: u8,
    device_out: *mut *mut DEVICE_OBJECT,
) -> NTSTATUS {
    // SAFETY: `name` is valid per the contract.
    let wide = unsafe { rtl::copy_unicode(name) };
    // SAFETY: per the contract.
    match unsafe {
        create_device(
            driver,
            extension_size,
            &wide,
            device_type,
            characteristics,
            exclusive != 0,
        )
    } {
        Ok(device) => {
            // SAFETY: per the contract.
            unsafe { device_out.write_unaligned(device) };
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

/// The I/O manager's extension of `device`.
///
/// # Safety
/// `device` must be a live device object.
pub(super) unsafe fn extra(device: *mut DEVICE_OBJECT) -> *mut DEVOBJ_EXTENSION {
    // SAFETY: `IoCreateDevice` stored this pointer.
    unsafe { (*device).DeviceObjectExtension }
}

/// What `ExtensionFlags` says that keeps a device from being opened or
/// attached to: it is going away.
const DOE_GOING: u32 =
    DOE_UNLOAD_PENDING | DOE_DELETE_PENDING | DOE_REMOVE_PENDING | DOE_REMOVE_PROCESSED;

/// # Safety
/// `device` must be a live device object with no remaining users.
unsafe fn destroy(device: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract; clearing Type makes a stale pointer fail
    // `check` instead of looking valid.
    unsafe {
        // The device below would be left pointing at freed memory, as
        // Windows leaves it.
        let below = (*extra(device)).AttachedTo;
        if !below.is_null() {
            debug::bugcheck(format_args!(
                "IoDeleteDevice: {device:p} was deleted while still attached to {below:p} \
                 (IoDetachDevice was not called)"
            ));
        }
        (*device).Type = 0;
        object::object::dereference(device.cast());
    }
}

/// Check whether `hint` lies on the attached device stack starting at `base`,
/// and if so take an OB reference on `hint` under `DATABASE`.
///
/// # Safety
/// `base` is a live `DEVICE_OBJECT`; `hint` is a caller-supplied device pointer
/// validated solely by pointer equality against live stack members.
pub(crate) unsafe fn reference_in_stack(
    base: *mut DEVICE_OBJECT,
    hint: *mut DEVICE_OBJECT,
) -> bool {
    if base.is_null() || hint.is_null() {
        return false;
    }
    let _database = DATABASE.lock();
    let mut cur = base;
    // SAFETY: walking `AttachedDevice` under `DATABASE` keeps stack members valid.
    unsafe {
        while !cur.is_null() {
            if cur == hint {
                object::object::reference(cur.cast());
                return true;
            }
            cur = (*cur).AttachedDevice;
        }
    }
    false
}

/// Mark `device` and every device attached above it `DOE_REMOVE_PENDING` under
/// `DATABASE`, rejecting new opens and attachments immediately on surprise
/// removal.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT` (typically a PDO held by the PnP tree).
pub(crate) unsafe fn mark_remove_pending(device: *mut DEVICE_OBJECT) {
    if device.is_null() {
        return;
    }
    let _g = DATABASE.lock();
    let mut cur = device;
    // SAFETY: walking `AttachedDevice` under `DATABASE`.
    unsafe {
        while !cur.is_null() {
            let ext = extra(cur);
            if !ext.is_null() {
                (*ext).ExtensionFlags |= DOE_REMOVE_PENDING;
            }
            cur = (*cur).AttachedDevice;
        }
    }
}

/// The object manager's call when the last pointer to a device has
/// gone: free the security descriptor it was given, and the power
/// manager's block.
///
/// # Safety
/// `body` is a device object nothing refers to any more.
pub(crate) unsafe extern "C" fn deleted(body: *mut core::ffi::c_void) {
    // SAFETY: per the contract; the descriptor is a pool block of the
    // kernel's, put there by `replace_security`.
    unsafe {
        let descriptor = (*body.cast::<DEVICE_OBJECT>()).SecurityDescriptor;
        if !descriptor.is_null() {
            pool::free(descriptor.cast()).ok();
        }
        // The block `IoCreateDevice` gave it, and only that: a block is
        // freed with the device it belongs to (`RealDevice`). A volume
        // mounted on it was dismounted before the device could go
        // (`io::mount`).
        let device = body.cast::<DEVICE_OBJECT>();
        let vpb = (*device).Vpb.cast::<VPB>();
        if !vpb.is_null() && (*vpb).RealDevice == device && pool::free(vpb.cast()).is_err() {
            debug::bugcheck(format_args!(
                "a device's volume parameter block {vpb:p} was freed before the device"
            ));
        }
        crate::power::run_down(body.cast());
        let ext = extra(device);
        if !ext.is_null() && (*ext).ExtensionFlags & DOE_NK_DRIVER_REF != 0 {
            (*ext).ExtensionFlags &= !DOE_NK_DRIVER_REF;
            let driver = (*device).DriverObject;
            if !driver.is_null() {
                object::object::dereference(driver.cast());
            }
        }
    }
}

/// Copy `device`'s self-relative security descriptor into a fresh byte buffer
/// under the I/O database lock, returning `Ok(None)` if the device has none or
/// `Err(STATUS_INSUFFICIENT_RESOURCES)` if memory is exhausted.
///
/// # Safety
/// `device` is a live device object the caller holds a pointer reference to.
pub(crate) unsafe fn copy_security(
    device: *mut DEVICE_OBJECT,
) -> Result<Option<alloc::vec::Vec<u8>>, NTSTATUS> {
    let _database = DATABASE.lock();
    // SAFETY: per the contract; `SecurityDescriptor` belongs to `DATABASE`.
    unsafe {
        let sd = (*device).SecurityDescriptor.cast::<u8>();
        if sd.is_null() {
            return Ok(None);
        }
        let len = crate::security::sd_length_raw(sd.cast()) as usize;
        crate::security::copied(sd, len)
            .map(Some)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)
    }
}

/// `DEVICE_TYPE`'s `OB_SECURITY_METHOD` (`IopGetSetSecurityObject` subset):
/// handles set, query, delete, and assign operations on a device's security
/// descriptor.
///
/// # Safety
/// Called by the object manager with valid pointers for the requested
/// `SECURITY_OPERATION_CODE`.
pub(crate) unsafe extern "C" fn security_procedure(
    object: *mut core::ffi::c_void,
    operation: u32,
    security_information: *mut u32,
    security_descriptor: *mut core::ffi::c_void,
    captured_length: *mut u32,
    _objects_security_descriptor: *mut *mut core::ffi::c_void,
    _pool_type: u32,
    generic_mapping: *const nk_ntabi::ob::GENERIC_MAPPING,
    _access_mode: i8,
) -> NTSTATUS {
    use crate::object::security::{
        ASSIGN_SECURITY_DESCRIPTOR, DELETE_SECURITY_DESCRIPTOR, QUERY_SECURITY_DESCRIPTOR,
        SET_SECURITY_DESCRIPTOR,
    };

    // SAFETY: per the contract.
    unsafe {
        match operation {
            SET_SECURITY_DESCRIPTOR => {
                if security_information.is_null() || security_descriptor.is_null() {
                    return STATUS_INVALID_PARAMETER;
                }
                let info = security_information.read_unaligned();
                let new = match crate::security::prepare_security_update(
                    security_descriptor,
                    info,
                    generic_mapping,
                ) {
                    Ok(c) => c,
                    Err(st) => return st,
                };
                match replace_security(object.cast::<DEVICE_OBJECT>(), |old| {
                    crate::security::merge_sd_block(old, &new, info)
                }) {
                    Some(()) => STATUS_SUCCESS,
                    None => STATUS_INSUFFICIENT_RESOURCES,
                }
            }
            QUERY_SECURITY_DESCRIPTOR => {
                if security_information.is_null() || captured_length.is_null() {
                    return STATUS_INVALID_PARAMETER;
                }
                let copy = match copy_security(object.cast::<DEVICE_OBJECT>()) {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        captured_length.write_unaligned(0);
                        return STATUS_SUCCESS;
                    }
                    Err(st) => return st,
                };
                match nk_security::parse_relative(&copy) {
                    Some(parts) => crate::security::descriptor::query_parts_raw(
                        Some(&parts),
                        security_information,
                        security_descriptor.cast(),
                        captured_length,
                    ),
                    None => STATUS_INVALID_SECURITY_DESCR,
                }
            }
            DELETE_SECURITY_DESCRIPTOR => STATUS_SUCCESS,
            ASSIGN_SECURITY_DESCRIPTOR => {
                if security_descriptor.is_null() {
                    return STATUS_SUCCESS;
                }
                match replace_security(object.cast::<DEVICE_OBJECT>(), |_| {
                    crate::security::capture(security_descriptor.cast())
                }) {
                    Some(()) => STATUS_SUCCESS,
                    None => STATUS_INSUFFICIENT_RESOURCES,
                }
            }
            _ => STATUS_INVALID_PARAMETER,
        }
    }
}

/// Give `device` the security descriptor `make` builds from the one it
/// has (null if none): a pool block, which the device then owns. `None`
/// from `make` changes nothing and is passed on.
///
/// # Safety
/// `device` is a device object the caller holds a pointer reference to.
pub(crate) unsafe fn replace_security(
    device: *mut DEVICE_OBJECT,
    make: impl FnOnce(*const u8) -> Option<*mut u8>,
) -> Option<()> {
    // SAFETY: per the contract. The pointer belongs to the database
    // lock, so two changes at once cannot both build on the same old
    // descriptor; the old block is freed once nothing can find it.
    unsafe {
        let old = {
            let _database = DATABASE.lock();
            let old = (*device).SecurityDescriptor;
            let new = make(old.cast())?;
            (*device).SecurityDescriptor = new.cast();
            old
        };
        if !old.is_null() {
            pool::free(old.cast()).ok();
        }
    }
    Some(())
}

/// One lock over every device's reference count, its `ExtensionFlags`
/// (delete pending among them), its place in a stack (`AttachedDevice`
/// and the extension's `AttachedTo`) and its security descriptor pointer, as on Windows (the I/O database lock). "The count has reached
/// zero" and "deletion is pending" are decided together or not at all:
/// whichever of `IoDeleteDevice` and the last dereference comes second
/// sees both, under the lock, and it alone frees the device, after
/// letting go.
/// Sealed token type owned by [`DATABASE`] so lock-requiring helpers like
/// [`top_locked`] accept only a real I/O database lock guard.
pub(super) struct IoDatabase;

static DATABASE: SpinLock<IoDatabase> = SpinLock::new(Rank::IoDatabase, IoDatabase);

/// Take the database lock, for what else of the I/O manager's Windows
/// keeps under it: a driver object's list of extensions.
pub(super) fn database() -> crate::kcore::spinlock::Guard<'static, IoDatabase> {
    DATABASE.lock()
}

/// [`IoDeleteDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iodeletedevice):
/// remove a device object. If it is still referenced (files open on
/// it, work items on their way) or another device is still attached to
/// it, it disappears from the namespace and the driver's list now and
/// is freed when the last reference has gone and that device has
/// detached ([`complete_delete`]).
///
/// A device is detached from the one below before it is deleted.
/// Windows frees one that is not and leaves the device below pointing
/// at freed memory; NK stops, naming both.
///
/// Mark `dev` deleted, unlink it from its driver, and free it once unreferenced.
pub(crate) fn delete_device(dev: &DevPtr<'_>) {
    let device = dev.as_ptr();
    // SAFETY: `dev` guarantees `device` is a live `DEVICE_OBJECT`; `check` validates it.
    unsafe {
        check(device, "IoDeleteDevice");
        destroy_timer(device);
        if (*device).Flags.load(core::sync::atomic::Ordering::Acquire)
            & super::shutdown::DO_SHUTDOWN_REGISTERED
            != 0
        {
            super::shutdown::unregister(dev);
        }
        let vpb = (*device).Vpb.cast::<VPB>();
        if !vpb.is_null() && (*vpb).RealDevice == device {
            super::mount::device_deleted(device);
        }
        object::remove(device.cast());
        let unreferenced = {
            let database = DATABASE.lock();
            if (*extra(device)).ExtensionFlags & DOE_DELETE_PENDING != 0 {
                debug::bugcheck(format_args!("IoDeleteDevice: {device:p} deleted twice"));
            }
            // Unlink from the driver's singly linked device list.
            let mut link = &raw mut (*(*device).DriverObject).DeviceObject;
            while !(*link).is_null() && *link != device {
                link = &raw mut (**link).NextDevice;
            }
            if *link == device {
                *link = (*device).NextDevice;
            }
            (*device).NextDevice = core::ptr::null_mut();
            (*extra(device)).ExtensionFlags |= DOE_DELETE_PENDING;
            ((*device).ReferenceCount == 0).then_some(database)
        };
        if let Some(database) = unreferenced {
            complete_delete(device, database);
        }
    }
}

/// [`IoDeleteDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iodeletedevice).
///
/// # Safety
/// `device` must be a device object created by `IoCreateDevice`.
pub(crate) unsafe extern "C" fn IoDeleteDevice(device: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract.
    let dev = unsafe { DevPtr::from_raw(device) };
    delete_device(&dev);
}

/// The `FastIoDetachDevice` routine of the driver of `device`, if it
/// has one.
///
/// # Safety
/// `device` is a live device object, whose driver's fast I/O table, if
/// it has one, is readable.
unsafe fn detach_routine(device: *mut DEVICE_OBJECT) -> Option<usize> {
    // SAFETY: per the contract; the table is the driver's memory and is
    // read field by field.
    unsafe {
        let table = (*(*device).DriverObject).FastIoDispatch.cast::<u8>();
        if table.is_null() {
            return None;
        }
        let size = table.cast::<u32>().read();
        let offset = fast_io_routine_offset(size, FAST_IO_DETACH_DEVICE)?;
        let routine = table.add(offset).cast::<usize>().read();
        (routine != 0).then_some(routine)
    }
}

/// Finish deleting `device`, which is marked delete-pending and has no
/// references, with the database lock held (`database`, given up here).
///
/// With nothing attached to it, it is freed. Otherwise the driver of
/// the device attached to it is told through its
/// [`FastIoDetachDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-fast_io_detach_device)
/// routine, if it has one, as the pinned kernel tells it; the device is
/// freed if that driver detached, and stays, deletion pending, until
/// [`IoDetachDevice`] if not.
///
/// # Safety
/// `device` is a live device object in that state.
unsafe fn complete_delete(
    device: *mut DEVICE_OBJECT,
    database: crate::kcore::spinlock::Guard<'_, IoDatabase>,
) {
    // SAFETY: per the contract. The device is counted across the call
    // into the driver, so nothing frees it meanwhile.
    unsafe {
        let attached = (*device).AttachedDevice;
        if attached.is_null() {
            drop(database);
            destroy(device);
            return;
        }
        let Some(routine) = detach_routine(attached) else {
            return;
        };
        (*device).ReferenceCount += 1;
        // Pin `attached` with an OB reference across the `DATABASE` unlock so
        // a concurrent deletion of `attached` cannot free it before `routine`
        // runs; `drop_on_unwind` releases it even if `FastIoDetachDevice` unwinds.
        let attached_ref = object::object::ObRef::<DEVICE_OBJECT>::new_typed(attached);
        drop(database);
        seh::drop_on_unwind(attached_ref, |_| {
            seh::call(
                routine,
                [attached.addr(), device.addr(), 0, 0],
                &Guard::Nothing,
            );
        });
        let unused = {
            let _database = DATABASE.lock();
            (*device).ReferenceCount -= 1;
            (*device).ReferenceCount == 0 && (*device).AttachedDevice.is_null()
        };
        if unused {
            destroy(device);
        }
    }
}

/// The top of the stack `device` is in, with the database lock held.
///
/// # Safety
/// `device` is a live device object.
unsafe fn top_locked(
    mut device: *mut DEVICE_OBJECT,
    _database: &crate::kcore::spinlock::Guard<'_, IoDatabase>,
) -> *mut DEVICE_OBJECT {
    // SAFETY: per the contract: the chain belongs to the lock, and a
    // device with another attached to it is not freed.
    unsafe {
        while !(*device).AttachedDevice.is_null() {
            device = (*device).AttachedDevice;
        }
    }
    device
}

/// The device at the top of the stack `device` is in: where a request
/// for any device of the stack is sent
/// ([`IoGetAttachedDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetattacheddevice)).
/// No reference is taken: it is the caller's to know that the stack
/// stays as it is, as it is a Windows driver's.
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe fn top(device: *mut DEVICE_OBJECT) -> *mut DEVICE_OBJECT {
    let database = DATABASE.lock();
    // SAFETY: per the contract.
    unsafe { top_locked(device, &database) }
}

/// Atomically set `bits` in `(*device).Flags`.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT`.
#[inline]
pub(crate) unsafe fn set_device_flags(device: *mut DEVICE_OBJECT, bits: u32) {
    // SAFETY: per the contract; `DEVICE_OBJECT.Flags` is `AtomicU32`.
    unsafe {
        (*device)
            .Flags
            .fetch_or(bits, core::sync::atomic::Ordering::AcqRel);
    }
}

/// Atomically clear `bits` in `(*device).Flags`.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT`.
#[inline]
pub(crate) unsafe fn clear_device_flags(device: *mut DEVICE_OBJECT, bits: u32) {
    // SAFETY: per the contract; `DEVICE_OBJECT.Flags` is `AtomicU32`.
    unsafe {
        (*device)
            .Flags
            .fetch_and(!bits, core::sync::atomic::Ordering::AcqRel);
    }
}

/// Clear `DO_DEVICE_INITIALIZING` on every device currently linked off
/// `(*driver).DeviceObject` while holding `DATABASE`.
///
/// # Safety
/// `driver` is a live `DRIVER_OBJECT`.
pub(crate) unsafe fn mark_driver_devices_initialized(driver: *mut DRIVER_OBJECT) {
    let _database = DATABASE.lock();
    // SAFETY: `DATABASE` protects `DRIVER_OBJECT.DeviceObject` and `NextDevice`.
    unsafe {
        let mut device = (*driver).DeviceObject;
        while !device.is_null() {
            clear_device_flags(device, DO_DEVICE_INITIALIZING);
            device = (*device).NextDevice;
        }
    }
}

/// [`IoAttachDeviceToDeviceStack`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioattachdevicetodevicestack):
/// put `source` on top of the stack `target` is in. Returns the device
/// it was attached to, which was the top, or null if that device is
/// still initialising, is going away, or has as deep a stack as an IRP
/// can serve.
///
/// What the pinned kernel hands on is handed on: `source` gets a
/// `StackSize` one more than the device it is attached to, that
/// device's `AlignmentRequirement` and `SectorSize`, its
/// `DO_DEVICE_IRP_REQUIRES_EXTENSION` flag and its start-pending mark;
/// the device attached to counts the attachment in `Spare1`.
///
/// Attach `source` onto the top of `target`'s device stack, returning the
/// previously highest device object or null if attachment is refused.
pub(crate) fn attach_to_stack(source: &DevPtr<'_>, target: &DevPtr<'_>) -> *mut DEVICE_OBJECT {
    let source = source.as_ptr();
    let target = target.as_ptr();
    // SAFETY: both `DevPtr`s are live device objects; `check` validates both.
    unsafe {
        check(source, "IoAttachDeviceToDeviceStack");
        check(target, "IoAttachDeviceToDeviceStack");
        let database = DATABASE.lock();
        let top = top_locked(target, &database);
        let flags = (*extra(top)).ExtensionFlags;
        let top_flags = (*top).Flags.load(core::sync::atomic::Ordering::Acquire);
        if top_flags & DO_DEVICE_INITIALIZING != 0
            || flags & DOE_GOING != 0
            || (*top).StackSize >= MAXIMUM_ATTACH_STACK_SIZE
        {
            return core::ptr::null_mut();
        }
        (*source).StackSize = (*top).StackSize + 1;
        (*source).AlignmentRequirement = (*top).AlignmentRequirement;
        (*source).SectorSize = (*top).SectorSize;
        (*extra(source)).ExtensionFlags |= flags & DOE_START_PENDING;
        set_device_flags(source, top_flags & DO_DEVICE_IRP_REQUIRES_EXTENSION);
        (*top).AttachedDevice = source;
        (*top).Spare1 = (*top).Spare1.wrapping_add(1);
        (*extra(source)).AttachedTo = top;
        top
    }
}

/// # Safety
/// Both are live device objects, and `source` is attached to nothing.
pub(crate) unsafe extern "C" fn IoAttachDeviceToDeviceStack(
    source: *mut DEVICE_OBJECT,
    target: *mut DEVICE_OBJECT,
) -> *mut DEVICE_OBJECT {
    // SAFETY: per the contract.
    let src = unsafe { DevPtr::from_raw(source) };
    // SAFETY: per the contract.
    let tgt = unsafe { DevPtr::from_raw(target) };
    attach_to_stack(&src, &tgt)
}

/// [`IoDetachDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iodetachdevice):
/// take the device attached to `target` off it. If `target` was deleted
/// meanwhile and has no references, it is freed now.
///
/// # Safety
/// `target` is a live device object with a device attached to it.
pub(crate) unsafe extern "C" fn IoDetachDevice(target: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract; `check` validates it.
    unsafe {
        check(target, "IoDetachDevice");
        let unused = {
            let database = DATABASE.lock();
            let attached = (*target).AttachedDevice;
            if attached.is_null() {
                debug::bugcheck(format_args!(
                    "IoDetachDevice: nothing is attached to {target:p}"
                ));
            }
            (*extra(attached)).AttachedTo = core::ptr::null_mut();
            (*target).AttachedDevice = core::ptr::null_mut();
            ((*extra(target)).ExtensionFlags & DOE_DELETE_PENDING != 0
                && (*target).ReferenceCount == 0)
                .then_some(database)
        };
        if let Some(database) = unused {
            complete_delete(target, database);
        }
    }
}

/// [`IoGetLowerDeviceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetlowerdeviceobject):
/// the next-lower device object beneath `device` in its stack, with a pointer
/// reference the caller gives up with `ObDereferenceObject`, or null if none.
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe extern "C" fn IoGetLowerDeviceObject(
    device: *mut DEVICE_OBJECT,
) -> *mut DEVICE_OBJECT {
    // SAFETY: per the contract; the stack chain belongs to `DATABASE`.
    unsafe {
        check(device, "IoGetLowerDeviceObject");
        let _database = DATABASE.lock();
        let lower = (*extra(device)).AttachedTo;
        if !lower.is_null() {
            object::object::reference(lower.cast());
        }
        lower
    }
}

/// [`IoEnumerateDeviceObjectList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioenumeratedeviceobjectlist):
/// list every device object owned by `driver`, taking a pointer reference on
/// each entry written. When `list` is smaller than the driver's device count,
/// fills and references as many entries as fit, writes the total count to
/// `actual`, and returns `STATUS_BUFFER_TOO_SMALL`, matching Windows.
///
/// # Safety
/// `driver` is a live driver object; `actual` is writable; `list` is null or
/// writable for `list_size` bytes.
pub(crate) unsafe extern "C" fn IoEnumerateDeviceObjectList(
    driver: *mut DRIVER_OBJECT,
    list: *mut *mut DEVICE_OBJECT,
    list_size: u32,
    actual: *mut u32,
) -> NTSTATUS {
    if driver.is_null() || actual.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let capacity = if list.is_null() {
        0
    } else {
        list_size as usize / size_of::<*mut DEVICE_OBJECT>()
    };
    // SAFETY: per the contract; `DriverObject.DeviceObject` list belongs to `DATABASE`.
    unsafe {
        let _database = DATABASE.lock();
        let mut count = 0u32;
        let mut cur = (*driver).DeviceObject;
        while !cur.is_null() {
            count += 1;
            cur = (*cur).NextDevice;
        }
        actual.write_unaligned(count);
        let to_copy = capacity.min(count as usize);
        let mut cur = (*driver).DeviceObject;
        for idx in 0..to_copy {
            object::object::reference(cur.cast());
            list.add(idx).write_unaligned(cur);
            cur = (*cur).NextDevice;
        }
        if capacity < count as usize {
            return STATUS_BUFFER_TOO_SMALL;
        }
    }
    STATUS_SUCCESS
}

/// Return an owned reference to the highest-level device attached to `device`.
pub(crate) fn attached_device_ref(device: &DevPtr<'_>) -> object::object::ObRef<DEVICE_OBJECT> {
    let raw = device.as_ptr();
    // SAFETY: `device` is a valid `DevPtr`; `top_locked` walks `AttachedDevice`
    // under `DATABASE` and references the top before releasing the lock.
    unsafe {
        let database = DATABASE.lock();
        let top = top_locked(raw, &database);
        object::object::ObRef::<DEVICE_OBJECT>::new_typed(top)
    }
}

/// [`IoGetAttachedDeviceReference`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetattacheddevicereference):
/// the top of the stack `device` is in, with a pointer reference the
/// caller gives up with `ObDereferenceObject`.
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe extern "C" fn IoGetAttachedDeviceReference(
    device: *mut DEVICE_OBJECT,
) -> *mut DEVICE_OBJECT {
    // SAFETY: per the contract.
    unsafe { check(device, "IoGetAttachedDeviceReference") };
    // SAFETY: `device` was validated above as a live `DEVICE_OBJECT`.
    let dev = unsafe { DevPtr::from_raw(device) };
    attached_device_ref(&dev).into_typed_raw()
}

/// [`IoGetAttachedDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetattacheddevice):
/// the highest-level device object attached to `device` (without taking an
/// extra reference).
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe extern "C" fn IoGetAttachedDevice(
    device: *mut DEVICE_OBJECT,
) -> *mut DEVICE_OBJECT {
    // SAFETY: per the contract.
    unsafe {
        check(device, "IoGetAttachedDevice");
        let database = DATABASE.lock();
        top_locked(device, &database)
    }
}

/// [`IoAttachDeviceToDeviceStackSafe`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioattachdevicetodevicestacksafe):
/// attach `source` to the top of `target`'s stack and write the previously
/// highest device into `*attached_to` before returning.
///
/// # Safety
/// `source` and `target` are live device objects; `attached_to` is writable.
pub(crate) unsafe extern "C" fn IoAttachDeviceToDeviceStackSafe(
    source: *mut DEVICE_OBJECT,
    target: *mut DEVICE_OBJECT,
    attached_to: *mut *mut DEVICE_OBJECT,
) -> NTSTATUS {
    if source.is_null() || target.is_null() || attached_to.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let src = unsafe { DevPtr::from_raw(source) };
    // SAFETY: per the contract.
    let tgt = unsafe { DevPtr::from_raw(target) };
    let lower = attach_to_stack(&src, &tgt);
    if lower.is_null() {
        return STATUS_NO_SUCH_DEVICE;
    }
    // SAFETY: per the contract.
    unsafe { attached_to.write_unaligned(lower) };
    STATUS_SUCCESS
}

/// [`IoGetBaseFileSystemDeviceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetbasefilesystemdeviceobject):
/// return the base file system device object associated with `file_object`.
///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`.
pub(crate) unsafe extern "C" fn IoGetBaseFileSystemDeviceObject(
    file_object: *mut FILE_OBJECT,
) -> *mut DEVICE_OBJECT {
    if file_object.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; read `(*dev).Vpb` under `VPB_LOCK` so a
    // concurrent `dismount_raw` cannot swap and free `dev_vpb` mid-read.
    unsafe {
        let vpb = (*file_object).Vpb.cast::<VPB>();
        if !vpb.is_null() && !(*vpb).DeviceObject.is_null() {
            return (*vpb).DeviceObject;
        }
        let dev = (*file_object).DeviceObject;
        if !dev.is_null() {
            let _lock = super::mount::lock_vpb();
            let dev_vpb = (*dev).Vpb.cast::<VPB>();
            let fs_dev = if !dev_vpb.is_null() && !(*dev_vpb).DeviceObject.is_null() {
                (*dev_vpb).DeviceObject
            } else {
                core::ptr::null_mut()
            };
            if !fs_dev.is_null() {
                return fs_dev;
            }
        }
        dev
    }
}

/// [`IoGetDiskDeviceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetdiskdeviceobject):
/// return a referenced pointer to the underlying disk/volume real device for a
/// mounted file system volume device object.
///
/// # Safety
/// `file_system_device` is a live `DEVICE_OBJECT`; `disk_device` is writable.
pub(crate) unsafe extern "C" fn IoGetDiskDeviceObject(
    file_system_device: *mut DEVICE_OBJECT,
    disk_device: *mut *mut DEVICE_OBJECT,
) -> NTSTATUS {
    if file_system_device.is_null() || disk_device.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; synchronize `VPB` lookup under `VPB_LOCK`
    // and check `DeviceObjectExtension->Vpb` (mounted FS volume device) before
    // falling back to `DeviceObject->Vpb`.
    unsafe {
        let real = {
            let _lock = super::mount::lock_vpb();
            let ext = (*file_system_device).DeviceObjectExtension;
            let ext_vpb = if !ext.is_null() {
                (*ext).Vpb.cast::<VPB>()
            } else {
                core::ptr::null_mut()
            };
            let vpb = if !ext_vpb.is_null() {
                ext_vpb
            } else {
                (*file_system_device).Vpb.cast::<VPB>()
            };
            if vpb.is_null() || (*vpb).RealDevice.is_null() {
                core::ptr::null_mut()
            } else {
                let real = (*vpb).RealDevice;
                object::object::reference(real.cast());
                real
            }
        };
        if real.is_null() {
            disk_device.write_unaligned(core::ptr::null_mut());
            return STATUS_INVALID_PARAMETER;
        }
        disk_device.write_unaligned(real);
    }
    STATUS_SUCCESS
}

/// [`IoAdjustStackSizeForRedirection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioadjuststacksizeforredirection):
/// ensure `source`'s stack size is at least `target`'s so an IRP can be
/// redirected without overflowing stack locations.
///
/// # Safety
/// `source` and `target` are live device objects; `adjusted` is null or
/// writable.
pub(crate) unsafe extern "C" fn IoAdjustStackSizeForRedirection(
    source: *mut DEVICE_OBJECT,
    target: *mut DEVICE_OBJECT,
    adjusted: *mut u8,
) -> NTSTATUS {
    if source.is_null() || target.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe {
        let _database = DATABASE.lock();
        let need = (*target).StackSize;
        let did = if (*source).StackSize < need {
            (*source).StackSize = need;
            let mut cur = (*source).AttachedDevice;
            let mut size = need;
            while !cur.is_null() {
                size = size.saturating_add(1);
                if (*cur).StackSize < size {
                    (*cur).StackSize = size;
                }
                cur = (*cur).AttachedDevice;
            }
            1u8
        } else {
            0u8
        };
        if !adjusted.is_null() {
            adjusted.write(did);
        }
    }
    STATUS_SUCCESS
}

/// Return a referenced handle to the bottom (lowest) device in `dev`'s stack.
pub(crate) fn attachment_base_ref(dev: &DevPtr<'_>) -> object::object::ObRef<DEVICE_OBJECT> {
    let device = dev.as_ptr();
    // SAFETY: `dev` is a live `DEVICE_OBJECT`; `check` validates it and
    // `DATABASE` stabilizes `AttachedTo`.
    unsafe {
        check(device, "IoGetDeviceAttachmentBaseRef");
        let _database = DATABASE.lock();
        let mut base = device;
        while !(*extra(base)).AttachedTo.is_null() {
            base = (*extra(base)).AttachedTo;
        }
        object::object::ObRef::new_typed(base)
    }
}

/// [`IoGetDeviceAttachmentBaseRef`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetdeviceattachmentbaseref):
/// the bottom of the stack `device` is in, with a pointer reference the
/// caller gives up with `ObDereferenceObject`.
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe extern "C" fn IoGetDeviceAttachmentBaseRef(
    device: *mut DEVICE_OBJECT,
) -> *mut DEVICE_OBJECT {
    // SAFETY: per the contract.
    let dev = unsafe { DevPtr::from_raw(device) };
    attachment_base_ref(&dev).into_typed_raw()
}

/// Take a reference on a device found by name, for a file about to be
/// opened on it, unless it has been deleted since it was found, or is
/// otherwise going away or not yet started (`ExtensionFlags`), as
/// Windows refuses the open.
///
/// # Safety
/// `device` is a device object whose memory the caller keeps alive (a
/// pointer reference).
pub(crate) unsafe fn reference_unless_deleted(device: *mut DEVICE_OBJECT) -> bool {
    let _database = DATABASE.lock();
    // SAFETY: per the contract; the mark and the count belong to the
    // lock. The private block is part of the device's own allocation.
    unsafe {
        if (*extra(device)).ExtensionFlags & (DOE_GOING | DOE_START_PENDING) != 0 {
            return false;
        }
        (*device).ReferenceCount += 1;
    }
    true
}

/// Take a reference on the device: an open file, a work item on its way.
///
/// # Safety
/// `device` must be a live device object.
pub(crate) unsafe fn reference(device: *mut DEVICE_OBJECT) {
    let _database = DATABASE.lock();
    // SAFETY: per the contract; the count belongs to the lock.
    unsafe { (*device).ReferenceCount += 1 };
}

/// Whether any device in the stack rooted at `pdo` currently holds a nonzero
/// `ReferenceCount` (open file handles or queued work items).
///
/// # Safety
/// `pdo` must be a live device object.
pub(crate) unsafe fn stack_has_references(pdo: *mut DEVICE_OBJECT) -> bool {
    let _database = DATABASE.lock();
    // SAFETY: per the contract; the attachment chain and ReferenceCount belong
    // to the device database lock.
    unsafe {
        let mut at = pdo;
        while !at.is_null() {
            if (*at).ReferenceCount > 0 {
                return true;
            }
            at = (*at).AttachedDevice;
        }
    }
    false
}

/// Drop a reference; free the device if it was deleted meanwhile and
/// this was the last.
///
/// # Safety
/// `device` must be a live device object the caller holds a reference
/// on, which it gives up.
pub(crate) unsafe fn dereference(device: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract. Nothing of the device is read after the
    // lock is dropped unless this call is the one to free it.
    unsafe {
        let (became_zero, last) = {
            let database = DATABASE.lock();
            (*device).ReferenceCount -= 1;
            let zero = (*device).ReferenceCount == 0;
            let deleting = (zero && (*extra(device)).ExtensionFlags & DOE_DELETE_PENDING != 0)
                .then_some(database);
            (zero, deleting)
        };
        if let Some(database) = last {
            complete_delete(device, database);
        }
        if became_zero {
            crate::pnp::engine::device_unreferenced();
        }
    }
}

/// Pool tag for `IoInitializeTimer` per-device timer blocks.
const TAG_IO_TIMER: u32 = u32::from_le_bytes(*b"IoTm");

/// Driver callback registered with [`IoInitializeTimer`].
pub(crate) type IoTimerRoutine = unsafe extern "C" fn(*mut DEVICE_OBJECT, *mut core::ffi::c_void);

/// Per-device 1-second periodic timer state stored at `DEVICE_OBJECT.Timer`.
/// `routine`, `context`, and `active` are synchronized by `lock` (`TableLeaf`)
/// so concurrent `IoInitializeTimer`/`IoStartTimer`/`IoStopTimer`/`io_timer_dpc`
/// calls never race.
struct IoTimerState {
    routine: crate::kcore::seh::DriverFn<IoTimerRoutine>,
    context: *mut core::ffi::c_void,
    active: bool,
}

// SAFETY: accessed exclusively under `IoTimerBlock::state` (`SpinLock`).
unsafe impl Send for IoTimerState {}

#[repr(C)]
struct IoTimerBlock {
    ktimer: nk_ntabi::ke::KTIMER,
    dpc: nk_ntabi::ke::KDPC,
    device: *mut DEVICE_OBJECT,
    state: SpinLock<IoTimerState>,
}

/// DPC firing once per second for an active [`IoTimerBlock`].
///
/// # Safety
/// `deferred_context` is a live [`IoTimerBlock`] pointer.
unsafe extern "C" fn io_timer_dpc(
    _dpc: *mut nk_ntabi::ke::KDPC,
    deferred_context: *mut core::ffi::c_void,
    _sys1: *mut core::ffi::c_void,
    _sys2: *mut core::ffi::c_void,
) {
    let block = deferred_context.cast::<IoTimerBlock>();
    if block.is_null() {
        return;
    }
    // SAFETY: `block` stays alive until `destroy_timer` cancels its timer and
    // flushes DPCs.
    let (active, device, routine, context) = unsafe {
        let st = (*block).state.lock();
        (st.active, (*block).device, st.routine, st.context)
    };
    if active {
        use crate::kcore::seh::{DriverCall, Guard};
        // SAFETY: invoking driver's registered `IO_TIMER_ROUTINE` at DISPATCH_LEVEL
        // behind an SEH guard frame (DPC root beneath is `Guard::Base`).
        let _ = unsafe { routine.call((device, context), &Guard::Nothing) };
    }
}

/// Cancel and free any [`IoTimerBlock`] attached to `device`.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT` being deleted.
unsafe fn destroy_timer(device: *mut DEVICE_OBJECT) {
    // SAFETY: caller owns exclusive teardown of `device`.
    unsafe {
        let block = (*device).Timer.cast::<IoTimerBlock>();
        if !block.is_null() {
            (*block).state.lock().active = false;
            crate::kcore::timer::cancel_and_settle(&raw mut (*block).ktimer);
            crate::kcore::dpc::flush();
            (*device).Timer = core::ptr::null_mut();
            pool::free(block.cast()).ok();
        }
    }
}

/// [`IoInitializeTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializetimer):
/// attach a 1-second periodic timer routine to `device`.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT`; `timer_routine` is a valid callback.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoInitializeTimer(
    device: *mut DEVICE_OBJECT,
    timer_routine: Option<IoTimerRoutine>,
    context: *mut core::ffi::c_void,
) -> NTSTATUS {
    let Some(routine) = timer_routine else {
        return STATUS_INVALID_PARAMETER;
    };
    if device.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    unsafe {
        check(device, "IoInitializeTimer");
        let existing = (*device).Timer.cast::<IoTimerBlock>();
        if !existing.is_null() {
            let mut st = (*existing).state.lock();
            st.routine = crate::kcore::seh::DriverFn::some(routine);
            st.context = context;
            return STATUS_SUCCESS;
        }
    }
    let raw = pool::alloc_zeroed(size_of::<IoTimerBlock>(), TAG_IO_TIMER).cast::<IoTimerBlock>();
    if raw.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: freshly allocated `IoTimerBlock`.
    unsafe {
        crate::kcore::timer::initialize(
            &mut *(&raw mut (*raw).ktimer).cast::<core::mem::MaybeUninit<_>>(),
            0,
        );
        crate::kcore::dpc::initialize(&raw mut (*raw).dpc, Some(io_timer_dpc), raw.cast());
        (*raw).device = device;
        (&raw mut (*raw).state).write(SpinLock::new(
            Rank::TableLeaf,
            IoTimerState {
                routine: crate::kcore::seh::DriverFn::some(routine),
                context,
                active: false,
            },
        ));
        (*device).Timer = raw.cast();
    }
    STATUS_SUCCESS
}

/// [`IoStartTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iostarttimer):
/// arm the 1-second periodic timer initialized on `device`.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT` initialized by [`IoInitializeTimer`].
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoStartTimer(device: *mut DEVICE_OBJECT) {
    if device.is_null() {
        return;
    }
    // SAFETY: per caller contract.
    unsafe {
        let block = (*device).Timer.cast::<IoTimerBlock>();
        if block.is_null() {
            return;
        }
        let should_arm = {
            let mut st = (*block).state.lock();
            let was = st.active;
            st.active = true;
            !was
        };
        if should_arm {
            let _ = crate::kcore::timer::set(
                &raw mut (*block).ktimer,
                -10_000_000, // 1 second relative
                1000,        // 1000 ms period
                &raw mut (*block).dpc,
            );
            // Re-check `active` under lock: if `IoStopTimer` raced after we
            // dropped `state.lock()` and before `timer::set` armed the timer,
            // cancel the newly armed timer now so it does not tick forever.
            if !(*block).state.lock().active {
                let _ = crate::kcore::timer::cancel(&raw mut (*block).ktimer);
            }
        }
    }
}

/// [`IoStopTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iostoptimer):
/// disarm the periodic timer on `device`.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoStopTimer(device: *mut DEVICE_OBJECT) {
    if device.is_null() {
        return;
    }
    // SAFETY: per caller contract.
    unsafe {
        let block = (*device).Timer.cast::<IoTimerBlock>();
        if block.is_null() {
            return;
        }
        (*block).state.lock().active = false;
        let _ = crate::kcore::timer::cancel(&raw mut (*block).ktimer);
    }
}
