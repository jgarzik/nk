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
    fn field<F>(&self, offset: usize) -> *mut F {
        self.raw.as_ptr().wrapping_byte_add(offset).cast::<F>()
    }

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
        let slot = self.field::<PVOID>(core::mem::offset_of!(DEVOBJ_EXTENSION, Vpb));
        // SAFETY: `self.raw` is live; caller holds the VPB lock.
        unsafe { slot.write(vpb.cast()) }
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

    fn field<F>(&self, offset: usize) -> *mut F {
        self.raw.as_ptr().wrapping_byte_add(offset).cast::<F>()
    }

    pub(crate) fn stack_size(&self) -> i8 {
        let slot = self.field::<i8>(core::mem::offset_of!(DEVICE_OBJECT, StackSize));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_stack_size(&self, size: i8) {
        let slot = self.field::<i8>(core::mem::offset_of!(DEVICE_OBJECT, StackSize));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.write(size) }
    }

    pub(crate) fn device_type(&self) -> u32 {
        let slot = self.field::<u32>(core::mem::offset_of!(DEVICE_OBJECT, DeviceType));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn characteristics(&self) -> u32 {
        let slot = self.field::<u32>(core::mem::offset_of!(DEVICE_OBJECT, Characteristics));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn sector_size(&self) -> u16 {
        let slot = self.field::<u16>(core::mem::offset_of!(DEVICE_OBJECT, SectorSize));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_sector_size(&self, size: u16) {
        let slot = self.field::<u16>(core::mem::offset_of!(DEVICE_OBJECT, SectorSize));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.write(size) }
    }

    pub(crate) fn alignment_requirement(&self) -> u32 {
        let slot = self.field::<u32>(core::mem::offset_of!(DEVICE_OBJECT, AlignmentRequirement));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_alignment_requirement(&self, align: u32) {
        let slot = self.field::<u32>(core::mem::offset_of!(DEVICE_OBJECT, AlignmentRequirement));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.write(align) }
    }

    pub(crate) fn driver_object(&self) -> *mut DRIVER_OBJECT {
        let slot =
            self.field::<*mut DRIVER_OBJECT>(core::mem::offset_of!(DEVICE_OBJECT, DriverObject));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn device_extension(&self) -> *mut core::ffi::c_void {
        let slot = self.field::<PVOID>(core::mem::offset_of!(DEVICE_OBJECT, DeviceExtension));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn vpb(&self) -> *mut VPB {
        let slot = self.field::<PVOID>(core::mem::offset_of!(DEVICE_OBJECT, Vpb));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.read() }.cast()
    }

    /// Assign `DEVICE_OBJECT.Vpb`.
    ///
    /// # Safety
    /// Caller holds the VPB lock and `vpb` is null or a live `VPB`.
    pub(crate) unsafe fn set_vpb(&self, vpb: *mut VPB) {
        let slot = self.field::<PVOID>(core::mem::offset_of!(DEVICE_OBJECT, Vpb));
        // SAFETY: `self.raw` is live; caller holds the VPB lock.
        unsafe { slot.write(vpb.cast()) }
    }

    pub(crate) fn device_lock_ptr(&self) -> *mut KEVENT {
        self.field::<KEVENT>(core::mem::offset_of!(DEVICE_OBJECT, DeviceLock))
    }

    pub(crate) fn current_irp(&self) -> *mut IRP {
        let slot = self.field::<*mut IRP>(core::mem::offset_of!(DEVICE_OBJECT, CurrentIrp));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn clear_current_irp(&self) {
        let slot = self.field::<*mut IRP>(core::mem::offset_of!(DEVICE_OBJECT, CurrentIrp));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        unsafe { slot.write(core::ptr::null_mut()) }
    }

    /// Assign `DEVICE_OBJECT.CurrentIrp`.
    ///
    /// # Safety
    /// Caller holds the cancel spin lock or StartIo serialization.
    pub(crate) unsafe fn set_current_irp(&self, irp: *mut IRP) {
        let slot = self.field::<*mut IRP>(core::mem::offset_of!(DEVICE_OBJECT, CurrentIrp));
        // SAFETY: `self.raw` is live; caller holds StartIo/cancel lock.
        unsafe { slot.write(irp) }
    }

    pub(crate) fn device_queue_ptr(&self) -> *mut KDEVICE_QUEUE {
        self.field::<KDEVICE_QUEUE>(core::mem::offset_of!(DEVICE_OBJECT, DeviceQueue))
    }

    pub(crate) fn queue_wait_entry_ptr(&self) -> *mut KDEVICE_QUEUE_ENTRY {
        self.field::<KDEVICE_QUEUE_ENTRY>(core::mem::offset_of!(
            DEVICE_OBJECT,
            Queue.WaitQueueEntry
        ))
    }

    pub(crate) fn queue_callback(&self) -> (usize, *mut core::ffi::c_void) {
        let routine_slot =
            self.field::<PVOID>(core::mem::offset_of!(DEVICE_OBJECT, Queue.DeviceRoutine));
        let context_slot =
            self.field::<PVOID>(core::mem::offset_of!(DEVICE_OBJECT, Queue.DeviceContext));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        let routine = unsafe { routine_slot.read() }.addr();
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        let context = unsafe { context_slot.read() };
        (routine, context)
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
        let routine_slot =
            self.field::<PVOID>(core::mem::offset_of!(DEVICE_OBJECT, Queue.DeviceRoutine));
        let context_slot =
            self.field::<PVOID>(core::mem::offset_of!(DEVICE_OBJECT, Queue.DeviceContext));
        // SAFETY: `self.raw` is live; caller guarantees callback validity.
        unsafe { routine_slot.write(core::ptr::with_exposed_provenance_mut(routine_addr)) };
        // SAFETY: `self.raw` is live; caller guarantees context validity.
        unsafe { context_slot.write(context) };
    }

    pub(crate) fn extension(&self) -> Option<DevExtPtr<'a>> {
        let slot = self.field::<*mut DEVOBJ_EXTENSION>(core::mem::offset_of!(
            DEVICE_OBJECT,
            DeviceObjectExtension
        ));
        // SAFETY: `self.raw` is a live `DEVICE_OBJECT` for `'a`.
        let ext = unsafe { slot.read() };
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
/// Size of `DEVICE_OBJECT`, compile-time checked to fit in 16-bit `Size`.
const DEVICE_OBJECT_SIZE: u32 = {
    const { assert!(size_of::<DEVICE_OBJECT>() <= 0xFFFF) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "size_of::<DEVICE_OBJECT>() is compile-time asserted to fit in u16/u32"
    )]
    {
        size_of::<DEVICE_OBJECT>() as u32
    }
};
/// The object's `Size` field is 16 bits.
const MAX_EXTENSION: u32 = 0xFFFF - DEVICE_OBJECT_SIZE;
/// Size of `VPB`, compile-time checked to fit in `i16`.
const VPB_SIZE: i16 = {
    const { assert!(size_of::<VPB>() <= i16::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "size_of::<VPB>() is compile-time asserted to fit in i16"
    )]
    {
        size_of::<VPB>() as i16
    }
};
/// Size of `KDEVICE_QUEUE`, compile-time checked to fit in `i16`.
const KDEVICE_QUEUE_SIZE: i16 = {
    const { assert!(size_of::<KDEVICE_QUEUE>() <= i16::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "size_of::<KDEVICE_QUEUE>() is compile-time asserted to fit in i16"
    )]
    {
        size_of::<KDEVICE_QUEUE>() as i16
    }
};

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
        // SAFETY: `vpb` is a fresh zeroed block of a VPB's size owned by this device.
        unsafe { (*vpb).Type = IO_TYPE_VPB };
        // SAFETY: `vpb` is a fresh block owned by this device.
        unsafe { (*vpb).Size = VPB_SIZE };
        // SAFETY: `vpb` is a fresh block owned by this device.
        unsafe { (*vpb).RealDevice = device };
        // SAFETY: `device` is a fresh, exclusively owned `DEVICE_OBJECT` block.
        unsafe { (*device).Vpb = vpb.cast() };
    }
    // SAFETY: `device` is a fresh, exclusively owned 16-byte-aligned block of `total` bytes.
    unsafe { (*device).SecurityDescriptor = default_sd.cast() };
    let extra = device
        .wrapping_byte_add(size_of::<DEVICE_OBJECT>() + ext)
        .cast::<DEVOBJ_EXTENSION>();
    // Windows leaves `Size` zero.
    // SAFETY: `extra` lies inside the fresh `total`-byte object block behind the extension.
    unsafe { (*extra).Type = IO_TYPE_DEVICE_OBJECT_EXTENSION };
    // SAFETY: `extra` lies inside the fresh `total`-byte object block.
    unsafe { (*extra).DeviceObject = device };
    // SAFETY: `device` is a fresh, exclusively owned `DEVICE_OBJECT` block.
    unsafe { (*device).Type = IO_TYPE_DEVICE };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "extension_size <= MAX_EXTENSION guarantees DEVICE_OBJECT_SIZE + extension_size <= u16::MAX"
    )]
    let device_size = (DEVICE_OBJECT_SIZE + extension_size) as u16;
    // SAFETY: `device` is a fresh, exclusively owned `DEVICE_OBJECT` block.
    unsafe { (*device).Size = device_size };
    // SAFETY: `device` is a fresh, exclusively owned `DEVICE_OBJECT` block.
    unsafe { (*device).DriverObject = driver };
    // Hold an OB pointer reference on `DRIVER_OBJECT` for the
    // entire lifetime of this `DEVICE_OBJECT` (released in `device::deleted`),
    // matching Windows so live/pending-delete devices keep the driver object
    // and its PE image mapped until `IRP_MJ_CLOSE` finishes.
    // SAFETY: `driver` is a live `DRIVER_OBJECT` per caller contract.
    if unsafe { object::object::is_object_of_type(driver.cast(), &object::object::DRIVER_TYPE) } {
        // SAFETY: `driver` was verified to be a live OB `DRIVER_TYPE` object.
        unsafe { object::object::reference(driver.cast()) };
        // SAFETY: `extra` lies inside the fresh exclusively owned object block.
        unsafe { (*extra).ExtensionFlags |= DOE_NK_DRIVER_REF };
    }
    // SAFETY: `device` is a fresh, exclusively owned `DEVICE_OBJECT` block.
    unsafe { (*device).DeviceType = device_type };
    // SAFETY: `device` is a fresh, exclusively owned `DEVICE_OBJECT` block.
    unsafe { (*device).Characteristics = characteristics };
    // SAFETY: `device` is a fresh, exclusively owned `DEVICE_OBJECT` block.
    unsafe { (*device).StackSize = 1 };
    // SAFETY: `device` is a fresh, exclusively owned `DEVICE_OBJECT` block.
    unsafe { (*device).DeviceObjectExtension = extra };
    if extension_size != 0 {
        let dev_ext = device.wrapping_add(1).cast();
        // SAFETY: `device` is a fresh, exclusively owned `DEVICE_OBJECT` block.
        unsafe { (*device).DeviceExtension = dev_ext };
    }
    // Cleared by the I/O manager once the driver's entry returns.
    let init_flags = DO_DEVICE_INITIALIZING | if exclusive { DO_EXCLUSIVE } else { 0 };
    // SAFETY: `device` is a fresh `DEVICE_OBJECT`; `Flags` is atomic.
    unsafe {
        (*device)
            .Flags
            .store(init_flags, core::sync::atomic::Ordering::Relaxed);
    }
    let lock_ptr = device
        .wrapping_byte_add(core::mem::offset_of!(DEVICE_OBJECT, DeviceLock))
        .cast::<KEVENT>();
    // SAFETY: `lock_ptr` points to the unexposed `DeviceLock` inside the fresh `DEVICE_OBJECT`.
    unsafe {
        kcore::wait::init_event_raw(lock_ptr, crate::kcore::EventKind::Synchronization, true);
    }
    let queue = device
        .wrapping_byte_add(core::mem::offset_of!(DEVICE_OBJECT, DeviceQueue))
        .cast::<KDEVICE_QUEUE>();
    // SAFETY: `queue` points to the unexposed `DeviceQueue` inside the fresh `DEVICE_OBJECT`.
    unsafe { (*queue).Type = DEVICE_QUEUE_OBJECT };
    // SAFETY: `queue` points to the unexposed `DeviceQueue` inside the fresh `DEVICE_OBJECT`.
    unsafe { (*queue).Size = KDEVICE_QUEUE_SIZE };
    let list_head = queue
        .wrapping_byte_add(core::mem::offset_of!(KDEVICE_QUEUE, DeviceListHead))
        .cast::<nk_ntabi::ke::LIST_ENTRY>();
    // SAFETY: `list_head` points to the unexposed `DeviceListHead` inside `DeviceQueue`.
    unsafe { (*list_head).Flink = list_head };
    // SAFETY: `list_head` points to the unexposed `DeviceListHead` inside `DeviceQueue`.
    unsafe { (*list_head).Blink = list_head };

    if !effective_name.is_empty() {
        // SAFETY: `body` is a live newly created OB `DEVICE_TYPE` object.
        let status = unsafe { object::insert(effective_name, body) };
        if !nt_success(status) {
            // SAFETY: insertion failed; drop the creation reference on `body`.
            unsafe { object::object::dereference(body) };
            return Err(status);
        }
        // SAFETY: `device` is a live `DEVICE_OBJECT`.
        unsafe { set_device_flags(device, DO_DEVICE_HAS_NAME) };
    }
    // Newest device first, as on Windows. The list belongs to the
    // database lock: devices are deleted, and others created, at the
    // same time.
    {
        let _database = DATABASE.lock();
        // SAFETY: `driver` is live and `DATABASE` guards `DRIVER_OBJECT.DeviceObject`.
        let head = unsafe { (*driver).DeviceObject };
        // SAFETY: `device` is live and `DATABASE` guards `DEVICE_OBJECT.NextDevice`.
        unsafe { (*device).NextDevice = head };
        // SAFETY: `driver` is live and `DATABASE` guards `DRIVER_OBJECT.DeviceObject`.
        unsafe { (*driver).DeviceObject = device };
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
    // The device below would be left pointing at freed memory, as
    // Windows leaves it.
    // SAFETY: `device` is a live `DEVICE_OBJECT` with a valid extension.
    let ext = unsafe { extra(device) };
    // SAFETY: `ext` is `device`'s live `DEVOBJ_EXTENSION`.
    let below = unsafe { (*ext).AttachedTo };
    if !below.is_null() {
        debug::bugcheck(format_args!(
            "IoDeleteDevice: {device:p} was deleted while still attached to {below:p} \
             (IoDetachDevice was not called)"
        ));
    }
    // Clearing `Type` makes a stale pointer fail `check` instead of looking valid.
    // SAFETY: `device` has no remaining users and is being torn down here.
    unsafe { (*device).Type = 0 };
    // SAFETY: releasing `IoCreateDevice`'s creation OB pointer reference on `device`.
    unsafe { object::object::dereference(device.cast()) };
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
    while !cur.is_null() {
        if cur == hint {
            // SAFETY: `cur` is a live `DEVICE_OBJECT` on `base`'s stack under `DATABASE`.
            unsafe { object::object::reference(cur.cast()) };
            return true;
        }
        // SAFETY: walking `AttachedDevice` under `DATABASE` keeps stack members valid.
        cur = unsafe { (*cur).AttachedDevice };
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
    while !cur.is_null() {
        // SAFETY: `cur` is a live `DEVICE_OBJECT` on the stack under `DATABASE`.
        let ext = unsafe { extra(cur) };
        if !ext.is_null() {
            // SAFETY: `ext` is `cur`'s live `DEVOBJ_EXTENSION` guarded by `DATABASE`.
            unsafe { (*ext).ExtensionFlags |= DOE_REMOVE_PENDING };
        }
        // SAFETY: walking `AttachedDevice` under `DATABASE` keeps stack members valid.
        cur = unsafe { (*cur).AttachedDevice };
    }
}

/// The object manager's call when the last pointer to a device has
/// gone: free the security descriptor it was given, and the power
/// manager's block.
///
/// # Safety
/// `body` is a device object nothing refers to any more.
pub(crate) unsafe extern "C" fn deleted(body: *mut core::ffi::c_void) {
    let device = body.cast::<DEVICE_OBJECT>();
    // SAFETY: `device` is a device object being finalized with exclusive ownership.
    let descriptor = unsafe { (*device).SecurityDescriptor };
    if !descriptor.is_null() {
        // SAFETY: the descriptor is a kernel pool block placed by `create_device`/`replace_security`.
        unsafe { pool::free(descriptor.cast()) }.ok();
    }
    // The block `IoCreateDevice` gave it, and only that: a block is
    // freed with the device it belongs to (`RealDevice`). A volume
    // mounted on it was dismounted before the device could go
    // (`io::mount`).
    // SAFETY: `device` is exclusively owned during OB deletion.
    let vpb = unsafe { (*device).Vpb }.cast::<VPB>();
    if !vpb.is_null() {
        // SAFETY: `vpb` is a live VPB associated with `device`.
        let real = unsafe { (*vpb).RealDevice };
        // SAFETY: `vpb` belongs to this `device` (`RealDevice == device`) and is freed with it.
        if real == device && unsafe { pool::free(vpb.cast()) }.is_err() {
            debug::bugcheck(format_args!(
                "a device's volume parameter block {vpb:p} was freed before the device"
            ));
        }
    }
    // SAFETY: `device` is being torn down; run down its power manager state.
    unsafe { crate::power::run_down(body.cast()) };
    // SAFETY: `device` is exclusively owned during OB deletion.
    let ext = unsafe { extra(device) };
    if !ext.is_null() {
        // SAFETY: `ext` is `device`'s `DEVOBJ_EXTENSION` in the same object block.
        let has_ref = unsafe { (*ext).ExtensionFlags } & DOE_NK_DRIVER_REF != 0;
        if has_ref {
            // SAFETY: `ext` is exclusively owned during OB deletion.
            unsafe { (*ext).ExtensionFlags &= !DOE_NK_DRIVER_REF };
            // SAFETY: `device` is exclusively owned during OB deletion.
            let driver = unsafe { (*device).DriverObject };
            if !driver.is_null() {
                // SAFETY: releases the OB reference on `DriverObject` taken in `create_device`.
                unsafe { object::object::dereference(driver.cast()) };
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
    // SAFETY: `device` is live and `SecurityDescriptor` belongs to `DATABASE`.
    let sd = unsafe { (*device).SecurityDescriptor }.cast::<u8>();
    if sd.is_null() {
        return Ok(None);
    }
    // SAFETY: `sd` is a valid self-relative security descriptor kept alive by `DATABASE`.
    let len = unsafe { crate::security::sd_length_raw(sd.cast()) } as usize;
    // SAFETY: `sd` is readable for `len` bytes under `DATABASE`.
    unsafe { crate::security::copied(sd, len) }
        .map(Some)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)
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

    match operation {
        SET_SECURITY_DESCRIPTOR => {
            if security_information.is_null() || security_descriptor.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: OB security method contract guarantees non-null `security_information` is readable.
            let info = unsafe { security_information.read_unaligned() };
            // SAFETY: OB security method contract guarantees `security_descriptor` and `generic_mapping` are valid.
            let new = match unsafe {
                crate::security::prepare_security_update(security_descriptor, info, generic_mapping)
            } {
                Ok(c) => c,
                Err(st) => return st,
            };
            let make = |old| {
                // SAFETY: `old` is null or a valid self-relative SD held under `DATABASE`.
                unsafe { crate::security::merge_sd_block(old, &new, info) }
            };
            // SAFETY: `object` is a live `DEVICE_OBJECT` referenced by the object manager.
            let updated = unsafe { replace_security(object.cast::<DEVICE_OBJECT>(), make) };
            match updated {
                Some(()) => STATUS_SUCCESS,
                None => STATUS_INSUFFICIENT_RESOURCES,
            }
        }
        QUERY_SECURITY_DESCRIPTOR => {
            if security_information.is_null() || captured_length.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: `object` is a live `DEVICE_OBJECT` referenced by the object manager.
            let copy = match unsafe { copy_security(object.cast::<DEVICE_OBJECT>()) } {
                Ok(Some(c)) => c,
                Ok(None) => {
                    // SAFETY: OB security method contract guarantees non-null `captured_length` is writable.
                    unsafe { captured_length.write_unaligned(0) };
                    return STATUS_SUCCESS;
                }
                Err(st) => return st,
            };
            match nk_security::parse_relative(&copy) {
                Some(parts) => {
                    // SAFETY: OB security method contract guarantees query output pointers are valid.
                    unsafe {
                        crate::security::descriptor::query_parts_raw(
                            Some(&parts),
                            security_information,
                            security_descriptor.cast(),
                            captured_length,
                        )
                    }
                }
                None => STATUS_INVALID_SECURITY_DESCR,
            }
        }
        DELETE_SECURITY_DESCRIPTOR => STATUS_SUCCESS,
        ASSIGN_SECURITY_DESCRIPTOR => {
            if security_descriptor.is_null() {
                return STATUS_SUCCESS;
            }
            let make = |_| {
                // SAFETY: OB security method contract guarantees `security_descriptor` is valid.
                unsafe { crate::security::capture(security_descriptor.cast()) }
            };
            // SAFETY: `object` is a live `DEVICE_OBJECT` referenced by the object manager.
            let assigned = unsafe { replace_security(object.cast::<DEVICE_OBJECT>(), make) };
            match assigned {
                Some(()) => STATUS_SUCCESS,
                None => STATUS_INSUFFICIENT_RESOURCES,
            }
        }
        _ => STATUS_INVALID_PARAMETER,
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
    // The pointer belongs to the database lock, so two changes at once cannot
    // both build on the same old descriptor; the old block is freed once
    // nothing can find it.
    let old = {
        let _database = DATABASE.lock();
        // SAFETY: `device` is live and `SecurityDescriptor` is guarded by `DATABASE`.
        let old = unsafe { (*device).SecurityDescriptor };
        let new = make(old.cast())?;
        // SAFETY: `device` is live and `SecurityDescriptor` is guarded by `DATABASE`.
        unsafe { (*device).SecurityDescriptor = new.cast() };
        old
    };
    if !old.is_null() {
        // SAFETY: `old` was replaced under `DATABASE` and is no longer reachable.
        unsafe { pool::free(old.cast()) }.ok();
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
    // SAFETY: `dev` guarantees `device` is a live `DEVICE_OBJECT`.
    unsafe { check(device, "IoDeleteDevice") };
    // SAFETY: `dev` guarantees `device` is a live `DEVICE_OBJECT` being deleted.
    unsafe { destroy_timer(device) };
    if dev.flags() & super::shutdown::DO_SHUTDOWN_REGISTERED != 0 {
        super::shutdown::unregister(dev);
    }
    let vpb = dev.vpb();
    if !vpb.is_null() {
        // SAFETY: `vpb` is a live VPB associated with `device`.
        let real = unsafe { (*vpb).RealDevice };
        if real == device {
            // SAFETY: `device` is a live `DEVICE_OBJECT` being deleted.
            unsafe { super::mount::device_deleted(device) };
        }
    }
    // SAFETY: `device` is a live OB `DEVICE_TYPE` object.
    unsafe { object::remove(device.cast()) };
    let unreferenced = {
        let database = DATABASE.lock();
        // SAFETY: `device` is live under `DATABASE`.
        let ext = unsafe { extra(device) };
        // SAFETY: `ext` is `device`'s live `DEVOBJ_EXTENSION` guarded by `DATABASE`.
        if unsafe { (*ext).ExtensionFlags } & DOE_DELETE_PENDING != 0 {
            debug::bugcheck(format_args!("IoDeleteDevice: {device:p} deleted twice"));
        }
        // Unlink from the driver's singly linked device list.
        // SAFETY: `device` is live under `DATABASE`.
        let driver = unsafe { (*device).DriverObject };
        let mut link = driver
            .wrapping_byte_add(core::mem::offset_of!(DRIVER_OBJECT, DeviceObject))
            .cast::<*mut DEVICE_OBJECT>();
        let found = loop {
            // SAFETY: `link` points to `DRIVER_OBJECT.DeviceObject` or a live `DEVICE_OBJECT.NextDevice` under `DATABASE`.
            let cur = unsafe { *link };
            if cur.is_null() {
                break false;
            }
            if cur == device {
                break true;
            }
            link = cur
                .wrapping_byte_add(core::mem::offset_of!(DEVICE_OBJECT, NextDevice))
                .cast::<*mut DEVICE_OBJECT>();
        };
        if found {
            // SAFETY: `device` is live under `DATABASE`.
            let next = unsafe { (*device).NextDevice };
            // SAFETY: `link` points to the predecessor slot holding `device` under `DATABASE`.
            unsafe { *link = next };
        }
        // SAFETY: `device` is live and unlinked under `DATABASE`.
        unsafe { (*device).NextDevice = core::ptr::null_mut() };
        // SAFETY: `ext` is `device`'s live `DEVOBJ_EXTENSION` guarded by `DATABASE`.
        unsafe { (*ext).ExtensionFlags |= DOE_DELETE_PENDING };
        // SAFETY: `device` is live and `ReferenceCount` belongs to `DATABASE`.
        (unsafe { (*device).ReferenceCount } == 0).then_some(database)
    };
    if let Some(database) = unreferenced {
        // SAFETY: `device` is delete-pending with `ReferenceCount == 0` under `database`.
        unsafe { complete_delete(device, database) };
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
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    let driver = unsafe { (*device).DriverObject };
    // SAFETY: `driver` is `device`'s live `DRIVER_OBJECT`.
    let table = unsafe { (*driver).FastIoDispatch }.cast::<u8>();
    if table.is_null() {
        return None;
    }
    // SAFETY: `table` is a readable driver fast-I/O table beginning with its `u32` byte size.
    let size = unsafe { table.cast::<u32>().read() };
    let offset = fast_io_routine_offset(size, FAST_IO_DETACH_DEVICE)?;
    let slot = table.wrapping_add(offset).cast::<usize>();
    // SAFETY: `fast_io_routine_offset` verified `offset` lies within `size` bytes of `table`.
    let routine = unsafe { slot.read() };
    (routine != 0).then_some(routine)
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
    // SAFETY: `device` is live and `AttachedDevice` is guarded by `database`.
    let attached = unsafe { (*device).AttachedDevice };
    if attached.is_null() {
        drop(database);
        // SAFETY: `device` is delete-pending, unreferenced, and has nothing attached.
        unsafe { destroy(device) };
        return;
    }
    // SAFETY: `attached` is a live `DEVICE_OBJECT` attached above `device` under `database`.
    let Some(routine) = (unsafe { detach_routine(attached) }) else {
        return;
    };
    // The device is counted across the call into the driver so nothing frees it meanwhile.
    // SAFETY: `device` is live and `ReferenceCount` belongs to `database`.
    unsafe { (*device).ReferenceCount += 1 };
    // Pin `attached` with an OB reference across the `DATABASE` unlock so
    // a concurrent deletion of `attached` cannot free it before `routine`
    // runs; `drop_on_unwind` releases it even if `FastIoDetachDevice` unwinds.
    // SAFETY: `attached` is a live OB `DEVICE_TYPE` object pinned under `database`.
    let attached_ref = unsafe { object::object::ObRef::<DEVICE_OBJECT>::new_typed(attached) };
    drop(database);
    seh::drop_on_unwind(attached_ref, |_| {
        // SAFETY: `routine` is `attached`'s `FastIoDetachDevice` callback; both devices are pinned.
        unsafe {
            seh::call(
                routine,
                [attached.addr(), device.addr(), 0, 0],
                &Guard::Nothing,
            );
        }
    });
    let unused = {
        let _database = DATABASE.lock();
        // SAFETY: `device` is live and `ReferenceCount` belongs to `DATABASE`.
        unsafe { (*device).ReferenceCount -= 1 };
        // SAFETY: `device` is live and `ReferenceCount` belongs to `DATABASE`.
        let zero_refs = unsafe { (*device).ReferenceCount } == 0;
        // SAFETY: `device` is live and `AttachedDevice` belongs to `DATABASE`.
        let detached = unsafe { (*device).AttachedDevice }.is_null();
        zero_refs && detached
    };
    if unused {
        // SAFETY: `device` is delete-pending, unreferenced, and detached.
        unsafe { destroy(device) };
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
    loop {
        // SAFETY: the attachment chain belongs to `DATABASE` and attached devices stay live.
        let next = unsafe { (*device).AttachedDevice };
        if next.is_null() {
            break;
        }
        device = next;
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
    // SAFETY: `driver` is live and `DATABASE` guards `DRIVER_OBJECT.DeviceObject`.
    let mut device = unsafe { (*driver).DeviceObject };
    while !device.is_null() {
        // SAFETY: `device` is a live `DEVICE_OBJECT` on `driver`'s list under `DATABASE`.
        unsafe { clear_device_flags(device, DO_DEVICE_INITIALIZING) };
        // SAFETY: `DATABASE` protects `DEVICE_OBJECT.NextDevice`.
        device = unsafe { (*device).NextDevice };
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
    // SAFETY: `source` came from a valid `DevPtr`.
    unsafe { check(source, "IoAttachDeviceToDeviceStack") };
    // SAFETY: `target` came from a valid `DevPtr`.
    unsafe { check(target, "IoAttachDeviceToDeviceStack") };
    let database = DATABASE.lock();
    // SAFETY: `target` is a live `DEVICE_OBJECT` under `database`.
    let top = unsafe { top_locked(target, &database) };
    // SAFETY: `top` is a live `DEVICE_OBJECT` on `target`'s stack under `database`.
    let top_ext = unsafe { extra(top) };
    // SAFETY: `top_ext` is `top`'s live `DEVOBJ_EXTENSION` guarded by `database`.
    let flags = unsafe { (*top_ext).ExtensionFlags };
    // SAFETY: `top` is a live `DEVICE_OBJECT`; `Flags` is atomic.
    let top_flags = unsafe { (*top).Flags.load(core::sync::atomic::Ordering::Acquire) };
    // SAFETY: `top` is a live `DEVICE_OBJECT` under `database`.
    let top_stack_size = unsafe { (*top).StackSize };
    if top_flags & DO_DEVICE_INITIALIZING != 0
        || flags & DOE_GOING != 0
        || top_stack_size >= MAXIMUM_ATTACH_STACK_SIZE
    {
        return core::ptr::null_mut();
    }
    // SAFETY: `source` is a live `DEVICE_OBJECT` under `database`.
    unsafe { (*source).StackSize = top_stack_size + 1 };
    // SAFETY: `top` is a live `DEVICE_OBJECT` under `database`.
    let top_align = unsafe { (*top).AlignmentRequirement };
    // SAFETY: `source` is a live `DEVICE_OBJECT` under `database`.
    unsafe { (*source).AlignmentRequirement = top_align };
    // SAFETY: `top` is a live `DEVICE_OBJECT` under `database`.
    let top_sector = unsafe { (*top).SectorSize };
    // SAFETY: `source` is a live `DEVICE_OBJECT` under `database`.
    unsafe { (*source).SectorSize = top_sector };
    // SAFETY: `source` is a live `DEVICE_OBJECT` under `database`.
    let source_ext = unsafe { extra(source) };
    // SAFETY: `source_ext` is `source`'s live `DEVOBJ_EXTENSION` guarded by `database`.
    unsafe { (*source_ext).ExtensionFlags |= flags & DOE_START_PENDING };
    // SAFETY: `source` is a live `DEVICE_OBJECT`.
    unsafe { set_device_flags(source, top_flags & DO_DEVICE_IRP_REQUIRES_EXTENSION) };
    // SAFETY: `top` is live and `AttachedDevice` is guarded by `database`.
    unsafe { (*top).AttachedDevice = source };
    // SAFETY: `top` is live under `database`.
    let spare1 = unsafe { (*top).Spare1 };
    // SAFETY: `top` is live under `database`.
    unsafe { (*top).Spare1 = spare1.wrapping_add(1) };
    // SAFETY: `source_ext` is `source`'s live `DEVOBJ_EXTENSION` guarded by `database`.
    unsafe { (*source_ext).AttachedTo = top };
    top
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
    // SAFETY: `target` is a live `DEVICE_OBJECT` per caller contract.
    unsafe { check(target, "IoDetachDevice") };
    let unused = {
        let database = DATABASE.lock();
        // SAFETY: `target` is live and `AttachedDevice` is guarded by `database`.
        let attached = unsafe { (*target).AttachedDevice };
        if attached.is_null() {
            debug::bugcheck(format_args!(
                "IoDetachDevice: nothing is attached to {target:p}"
            ));
        }
        // SAFETY: `attached` is a live `DEVICE_OBJECT` attached above `target`.
        let attached_ext = unsafe { extra(attached) };
        // SAFETY: `attached_ext` is `attached`'s live `DEVOBJ_EXTENSION` guarded by `database`.
        unsafe { (*attached_ext).AttachedTo = core::ptr::null_mut() };
        // SAFETY: `target` is live and `AttachedDevice` is guarded by `database`.
        unsafe { (*target).AttachedDevice = core::ptr::null_mut() };
        // SAFETY: `target` is live under `database`.
        let target_ext = unsafe { extra(target) };
        // SAFETY: `target_ext` is `target`'s live `DEVOBJ_EXTENSION` guarded by `database`.
        let delete_pending = unsafe { (*target_ext).ExtensionFlags } & DOE_DELETE_PENDING != 0;
        // SAFETY: `target` is live and `ReferenceCount` belongs to `database`.
        let unreferenced = unsafe { (*target).ReferenceCount } == 0;
        (delete_pending && unreferenced).then_some(database)
    };
    if let Some(database) = unused {
        // SAFETY: `target` is delete-pending, unreferenced, and just detached under `database`.
        unsafe { complete_delete(target, database) };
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
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    unsafe { check(device, "IoGetLowerDeviceObject") };
    let _database = DATABASE.lock();
    // SAFETY: `device` is live under `DATABASE`.
    let ext = unsafe { extra(device) };
    // SAFETY: `ext` is `device`'s live `DEVOBJ_EXTENSION` guarded by `DATABASE`.
    let lower = unsafe { (*ext).AttachedTo };
    if !lower.is_null() {
        // SAFETY: `lower` is a live `DEVICE_OBJECT` pinned by the stack under `DATABASE`.
        unsafe { object::object::reference(lower.cast()) };
    }
    lower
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
    let _database = DATABASE.lock();
    let mut count = 0u32;
    // SAFETY: `driver` is live and `DRIVER_OBJECT.DeviceObject` belongs to `DATABASE`.
    let mut cur = unsafe { (*driver).DeviceObject };
    while !cur.is_null() {
        count += 1;
        // SAFETY: `cur` is a live `DEVICE_OBJECT` on `driver`'s list under `DATABASE`.
        cur = unsafe { (*cur).NextDevice };
    }
    // SAFETY: non-null `actual` is writable per caller contract.
    unsafe { actual.write_unaligned(count) };
    let to_copy = capacity.min(count as usize);
    // SAFETY: `driver` is live and `DRIVER_OBJECT.DeviceObject` belongs to `DATABASE`.
    let mut cur = unsafe { (*driver).DeviceObject };
    for idx in 0..to_copy {
        // SAFETY: `cur` is a live OB `DEVICE_TYPE` object on `driver`'s list under `DATABASE`.
        unsafe { object::object::reference(cur.cast()) };
        let dst = list.wrapping_add(idx);
        // SAFETY: `idx < to_copy <= capacity` lies within caller's writable `list` buffer.
        unsafe { dst.write_unaligned(cur) };
        // SAFETY: `cur` is a live `DEVICE_OBJECT` on `driver`'s list under `DATABASE`.
        cur = unsafe { (*cur).NextDevice };
    }
    if capacity < count as usize {
        return STATUS_BUFFER_TOO_SMALL;
    }
    STATUS_SUCCESS
}

/// Return an owned reference to the highest-level device attached to `device`.
pub(crate) fn attached_device_ref(device: &DevPtr<'_>) -> object::object::ObRef<DEVICE_OBJECT> {
    let raw = device.as_ptr();
    let database = DATABASE.lock();
    // SAFETY: `raw` is a live `DEVICE_OBJECT` under `database`.
    let top = unsafe { top_locked(raw, &database) };
    // SAFETY: `top` is a live `DEVICE_OBJECT` on `raw`'s stack under `database`.
    unsafe { object::object::ObRef::<DEVICE_OBJECT>::new_typed(top) }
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
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    unsafe { check(device, "IoGetAttachedDevice") };
    let database = DATABASE.lock();
    // SAFETY: `device` is a live `DEVICE_OBJECT` under `database`.
    unsafe { top_locked(device, &database) }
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
    // SAFETY: `file_object` is a live `FILE_OBJECT` per caller contract.
    let vpb = unsafe { (*file_object).Vpb }.cast::<VPB>();
    if !vpb.is_null() {
        // SAFETY: `vpb` is a live VPB referenced by `file_object`.
        let fs_dev = unsafe { (*vpb).DeviceObject };
        if !fs_dev.is_null() {
            return fs_dev;
        }
    }
    // SAFETY: `file_object` is a live `FILE_OBJECT` per caller contract.
    let dev = unsafe { (*file_object).DeviceObject };
    if !dev.is_null() {
        // Read `(*dev).Vpb` under `VPB_LOCK` so a concurrent `dismount_raw`
        // cannot swap and free `dev_vpb` mid-read.
        let _lock = super::mount::lock_vpb();
        // SAFETY: `dev` is a live `DEVICE_OBJECT` and `VPB_LOCK` guards `Vpb`.
        let dev_vpb = unsafe { (*dev).Vpb }.cast::<VPB>();
        if !dev_vpb.is_null() {
            // SAFETY: `dev_vpb` stays live while `VPB_LOCK` is held.
            let fs_dev = unsafe { (*dev_vpb).DeviceObject };
            if !fs_dev.is_null() {
                return fs_dev;
            }
        }
    }
    dev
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
    // Synchronize `VPB` lookup under `VPB_LOCK` and check
    // `DeviceObjectExtension->Vpb` (mounted FS volume device) before falling
    // back to `DeviceObject->Vpb`.
    let real = {
        let _lock = super::mount::lock_vpb();
        // SAFETY: `file_system_device` is a live `DEVICE_OBJECT` per caller contract.
        let ext = unsafe { (*file_system_device).DeviceObjectExtension };
        let ext_vpb = if !ext.is_null() {
            // SAFETY: `ext` is `file_system_device`'s live `DEVOBJ_EXTENSION` under `VPB_LOCK`.
            unsafe { (*ext).Vpb }.cast::<VPB>()
        } else {
            core::ptr::null_mut()
        };
        let vpb = if !ext_vpb.is_null() {
            ext_vpb
        } else {
            // SAFETY: `file_system_device` is live and `Vpb` is guarded by `VPB_LOCK`.
            unsafe { (*file_system_device).Vpb }.cast::<VPB>()
        };
        if vpb.is_null() {
            core::ptr::null_mut()
        } else {
            // SAFETY: `vpb` stays live while `VPB_LOCK` is held.
            let real = unsafe { (*vpb).RealDevice };
            if !real.is_null() {
                // SAFETY: `real` is a live OB `DEVICE_TYPE` object pinned by `vpb` under `VPB_LOCK`.
                unsafe { object::object::reference(real.cast()) };
            }
            real
        }
    };
    if real.is_null() {
        // SAFETY: non-null `disk_device` is writable per caller contract.
        unsafe { disk_device.write_unaligned(core::ptr::null_mut()) };
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: non-null `disk_device` is writable per caller contract.
    unsafe { disk_device.write_unaligned(real) };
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
    let did = {
        let _database = DATABASE.lock();
        // SAFETY: `target` is a live `DEVICE_OBJECT` under `DATABASE`.
        let need = unsafe { (*target).StackSize };
        // SAFETY: `source` is a live `DEVICE_OBJECT` under `DATABASE`.
        if unsafe { (*source).StackSize } < need {
            // SAFETY: `source` is a live `DEVICE_OBJECT` under `DATABASE`.
            unsafe { (*source).StackSize = need };
            // SAFETY: `source` is live and `AttachedDevice` belongs to `DATABASE`.
            let mut cur = unsafe { (*source).AttachedDevice };
            let mut size = need;
            while !cur.is_null() {
                size = size.saturating_add(1);
                // SAFETY: `cur` is a live `DEVICE_OBJECT` on `source`'s stack under `DATABASE`.
                if unsafe { (*cur).StackSize } < size {
                    // SAFETY: `cur` is a live `DEVICE_OBJECT` under `DATABASE`.
                    unsafe { (*cur).StackSize = size };
                }
                // SAFETY: `cur` is live and `AttachedDevice` belongs to `DATABASE`.
                cur = unsafe { (*cur).AttachedDevice };
            }
            1u8
        } else {
            0u8
        }
    };
    if !adjusted.is_null() {
        // SAFETY: non-null `adjusted` is writable per caller contract.
        unsafe { adjusted.write(did) };
    }
    STATUS_SUCCESS
}

/// Return a referenced handle to the bottom (lowest) device in `dev`'s stack.
pub(crate) fn attachment_base_ref(dev: &DevPtr<'_>) -> object::object::ObRef<DEVICE_OBJECT> {
    let device = dev.as_ptr();
    // SAFETY: `dev` guarantees `device` is a live `DEVICE_OBJECT`.
    unsafe { check(device, "IoGetDeviceAttachmentBaseRef") };
    let _database = DATABASE.lock();
    let mut base = device;
    loop {
        // SAFETY: `base` is a live `DEVICE_OBJECT` under `DATABASE`.
        let ext = unsafe { extra(base) };
        // SAFETY: `ext` is `base`'s live `DEVOBJ_EXTENSION` guarded by `DATABASE`.
        let lower = unsafe { (*ext).AttachedTo };
        if lower.is_null() {
            break;
        }
        base = lower;
    }
    // SAFETY: `base` is a live `DEVICE_OBJECT` on `dev`'s stack under `DATABASE`.
    unsafe { object::object::ObRef::new_typed(base) }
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
    // SAFETY: `device` is a live `DEVICE_OBJECT` with its extension in the same block.
    let ext = unsafe { extra(device) };
    // SAFETY: `ext` is `device`'s live `DEVOBJ_EXTENSION` guarded by `DATABASE`.
    if unsafe { (*ext).ExtensionFlags } & (DOE_GOING | DOE_START_PENDING) != 0 {
        return false;
    }
    // SAFETY: `device` is live and `ReferenceCount` belongs to `DATABASE`.
    unsafe { (*device).ReferenceCount += 1 };
    true
}

/// Take a reference on the device: an open file, a work item on its way.
///
/// # Safety
/// `device` must be a live device object.
pub(crate) unsafe fn reference(device: *mut DEVICE_OBJECT) {
    let _database = DATABASE.lock();
    // SAFETY: `device` is live and `ReferenceCount` belongs to `DATABASE`.
    unsafe { (*device).ReferenceCount += 1 };
}

/// Whether any device in the stack rooted at `pdo` currently holds a nonzero
/// `ReferenceCount` (open file handles or queued work items).
///
/// # Safety
/// `pdo` must be a live device object.
pub(crate) unsafe fn stack_has_references(pdo: *mut DEVICE_OBJECT) -> bool {
    let _database = DATABASE.lock();
    let mut at = pdo;
    while !at.is_null() {
        // SAFETY: `at` is a live `DEVICE_OBJECT` on `pdo`'s stack under `DATABASE`.
        if unsafe { (*at).ReferenceCount } > 0 {
            return true;
        }
        // SAFETY: `at` is live and `AttachedDevice` belongs to `DATABASE`.
        at = unsafe { (*at).AttachedDevice };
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
    // Nothing of `device` is read after `DATABASE` is dropped unless this call
    // is the one to free it.
    let (became_zero, last) = {
        let database = DATABASE.lock();
        // SAFETY: `device` is live and `ReferenceCount` belongs to `database`.
        unsafe { (*device).ReferenceCount -= 1 };
        // SAFETY: `device` is live and `ReferenceCount` belongs to `database`.
        let zero = unsafe { (*device).ReferenceCount } == 0;
        let deleting = if zero {
            // SAFETY: `device` is live under `database`.
            let ext = unsafe { extra(device) };
            // SAFETY: `ext` is `device`'s live `DEVOBJ_EXTENSION` guarded by `database`.
            (unsafe { (*ext).ExtensionFlags } & DOE_DELETE_PENDING != 0).then_some(database)
        } else {
            None
        };
        (zero, deleting)
    };
    if let Some(database) = last {
        // SAFETY: `device` is delete-pending with `ReferenceCount == 0` under `database`.
        unsafe { complete_delete(device, database) };
    }
    if became_zero {
        crate::pnp::engine::device_unreferenced();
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
    let state_ptr = block
        .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, state))
        .cast::<SpinLock<IoTimerState>>();
    let (active, routine, context) = {
        // SAFETY: `block` stays alive until `destroy_timer` cancels its timer and flushes DPCs.
        let st = unsafe { &*state_ptr }.lock();
        (st.active, st.routine, st.context)
    };
    // SAFETY: `block.device` is immutable for the lifetime of `IoTimerBlock`.
    let device = unsafe { (*block).device };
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
    let block = unsafe { (*device).Timer }.cast::<IoTimerBlock>();
    if !block.is_null() {
        let state_ptr = block
            .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, state))
            .cast::<SpinLock<IoTimerState>>();
        // SAFETY: `block` is live until freed below.
        unsafe { &*state_ptr }.lock().active = false;
        let ktimer = block
            .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, ktimer))
            .cast::<nk_ntabi::ke::KTIMER>();
        // SAFETY: `ktimer` was initialized in `IoInitializeTimer` and `block` is live.
        unsafe { crate::kcore::timer::cancel_and_settle(ktimer) };
        crate::kcore::dpc::flush();
        // SAFETY: caller owns exclusive teardown of `device`.
        unsafe { (*device).Timer = core::ptr::null_mut() };
        // SAFETY: timer is cancelled and DPCs flushed; `block` is uniquely owned here.
        unsafe { pool::free(block.cast()) }.ok();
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
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    unsafe { check(device, "IoInitializeTimer") };
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    let existing = unsafe { (*device).Timer }.cast::<IoTimerBlock>();
    if !existing.is_null() {
        let state_ptr = existing
            .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, state))
            .cast::<SpinLock<IoTimerState>>();
        // SAFETY: `existing` is a live `IoTimerBlock` attached to `device`.
        let mut st = unsafe { &*state_ptr }.lock();
        st.routine = crate::kcore::seh::DriverFn::some(routine);
        st.context = context;
        return STATUS_SUCCESS;
    }
    let raw = pool::alloc_zeroed(size_of::<IoTimerBlock>(), TAG_IO_TIMER).cast::<IoTimerBlock>();
    if raw.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let ktimer_uninit = raw
        .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, ktimer))
        .cast::<core::mem::MaybeUninit<nk_ntabi::ke::KTIMER>>();
    // SAFETY: `raw` is a freshly allocated exclusive `IoTimerBlock`.
    let ktimer_ref = unsafe { &mut *ktimer_uninit };
    crate::kcore::timer::initialize(ktimer_ref, 0);
    let dpc_ptr = raw
        .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, dpc))
        .cast::<nk_ntabi::ke::KDPC>();
    // SAFETY: `dpc_ptr` points to the unexposed `dpc` slot in the fresh `IoTimerBlock`.
    unsafe { crate::kcore::dpc::initialize(dpc_ptr, Some(io_timer_dpc), raw.cast()) };
    // SAFETY: `raw` is a freshly allocated exclusive `IoTimerBlock`.
    unsafe { (*raw).device = device };
    let state_slot = raw
        .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, state))
        .cast::<SpinLock<IoTimerState>>();
    // SAFETY: `state_slot` is writable inside the freshly allocated `IoTimerBlock`.
    unsafe {
        state_slot.write(SpinLock::new(
            Rank::TableLeaf,
            IoTimerState {
                routine: crate::kcore::seh::DriverFn::some(routine),
                context,
                active: false,
            },
        ));
    }
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    unsafe { (*device).Timer = raw.cast() };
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
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    let block = unsafe { (*device).Timer }.cast::<IoTimerBlock>();
    if block.is_null() {
        return;
    }
    let state_ptr = block
        .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, state))
        .cast::<SpinLock<IoTimerState>>();
    let should_arm = {
        // SAFETY: `block` is a live `IoTimerBlock` attached to `device`.
        let mut st = unsafe { &*state_ptr }.lock();
        let was = st.active;
        st.active = true;
        !was
    };
    if should_arm {
        let ktimer = block
            .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, ktimer))
            .cast::<nk_ntabi::ke::KTIMER>();
        let dpc = block
            .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, dpc))
            .cast::<nk_ntabi::ke::KDPC>();
        // SAFETY: `ktimer` and `dpc` were initialized in `IoInitializeTimer` and `block` is live.
        let _ = unsafe {
            crate::kcore::timer::set(
                ktimer,
                -10_000_000, // 1 second relative
                1000,        // 1000 ms period
                dpc,
            )
        };
        // Re-check `active` under lock: if `IoStopTimer` raced after we
        // dropped `state.lock()` and before `timer::set` armed the timer,
        // cancel the newly armed timer now so it does not tick forever.
        // SAFETY: `block` is a live `IoTimerBlock` attached to `device`.
        if !unsafe { &*state_ptr }.lock().active {
            // SAFETY: `ktimer` is an initialized timer in live `block`.
            let _ = unsafe { crate::kcore::timer::cancel(ktimer) };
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
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    let block = unsafe { (*device).Timer }.cast::<IoTimerBlock>();
    if block.is_null() {
        return;
    }
    let state_ptr = block
        .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, state))
        .cast::<SpinLock<IoTimerState>>();
    // SAFETY: `block` is a live `IoTimerBlock` attached to `device`.
    unsafe { &*state_ptr }.lock().active = false;
    let ktimer = block
        .wrapping_byte_add(core::mem::offset_of!(IoTimerBlock, ktimer))
        .cast::<nk_ntabi::ke::KTIMER>();
    // SAFETY: `ktimer` is an initialized timer in live `block`.
    let _ = unsafe { crate::kcore::timer::cancel(ktimer) };
}
