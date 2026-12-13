//! WDK driver DDI exports extracted from `kernel/io/device.rs`.

#![allow(non_snake_case)]

use super::super::device::*;
use crate::kcore::{Rank, SpinLock};
use crate::memory::pool;
use crate::{debug, object, rtl};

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

/// [`IoDeleteDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iodeletedevice).
///
/// # Safety
/// `device` must be a device object created by `IoCreateDevice`.
pub(crate) unsafe extern "C" fn IoDeleteDevice(device: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract.
    let dev = unsafe { DevPtr::from_raw(device) };
    delete_device(&dev);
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
        // SAFETY: `target` is a live `DEVICE_OBJECT` guarded by `database`.
        let target_view = unsafe { DevPtr::from_raw(target) };
        let attached = target_view.attached_device();
        if attached.is_null() {
            debug::bugcheck(format_args!(
                "IoDetachDevice: nothing is attached to {target:p}"
            ));
        }
        // SAFETY: `attached` is a live `DEVICE_OBJECT` attached above `target`.
        let attached_view = unsafe { DevPtr::from_raw(attached) };
        if let Some(attached_ext) = attached_view.extension() {
            // SAFETY: `database` is held; detaching `attached` from `target`.
            unsafe { attached_ext.set_attached_to(core::ptr::null_mut()) };
        }
        // SAFETY: `database` is held; clearing `target.AttachedDevice`.
        unsafe { target_view.set_attached_device(core::ptr::null_mut()) };
        let delete_pending = target_view
            .extension()
            .is_some_and(|ext| ext.extension_flags() & DOE_DELETE_PENDING != 0);
        let unreferenced = target_view.reference_count() == 0;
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
    // SAFETY: `device` is a live `DEVICE_OBJECT` under `DATABASE`.
    let lower = unsafe { DevPtr::from_raw(device) }
        .extension()
        .map_or(core::ptr::null_mut(), |ext| ext.attached_to());
    if !lower.is_null() {
        // SAFETY: `lower` is a live `DEVICE_OBJECT` pinned by the stack under `DATABASE`.
        return unsafe { object::object::ObRef::<DEVICE_OBJECT>::new_typed(lower) }
            .into_typed_raw();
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
        cur = unsafe { DevPtr::from_raw(cur) }.next_device();
    }
    // SAFETY: non-null `actual` is writable per caller contract.
    unsafe { actual.write_unaligned(count) };
    let to_copy = capacity.min(count as usize);
    // SAFETY: `driver` is live and `DRIVER_OBJECT.DeviceObject` belongs to `DATABASE`.
    let mut cur = unsafe { (*driver).DeviceObject };
    for idx in 0..to_copy {
        // SAFETY: `cur` is a live OB `DEVICE_TYPE` object on `driver`'s list under `DATABASE`.
        let owned = unsafe { object::object::ObRef::<DEVICE_OBJECT>::new_typed(cur) };
        let dst = list.wrapping_add(idx);
        // SAFETY: `idx < to_copy <= capacity` lies within caller's writable `list` buffer.
        unsafe { dst.write_unaligned(owned.into_typed_raw()) };
        // SAFETY: `cur` is a live `DEVICE_OBJECT` on `driver`'s list under `DATABASE`.
        cur = unsafe { DevPtr::from_raw(cur) }.next_device();
    }
    if capacity < count as usize {
        return STATUS_BUFFER_TOO_SMALL;
    }
    STATUS_SUCCESS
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
        let _lock = super::super::mount::lock_vpb();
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
        let _lock = super::super::mount::lock_vpb();
        // SAFETY: `file_system_device` is a live `DEVICE_OBJECT` per caller contract.
        let fs_view = unsafe { DevPtr::from_raw(file_system_device) };
        let ext_vpb = fs_view
            .extension()
            .map_or(core::ptr::null_mut(), |ext| ext.vpb());
        let vpb = if !ext_vpb.is_null() {
            ext_vpb
        } else {
            fs_view.vpb()
        };
        if vpb.is_null() {
            None
        } else {
            // SAFETY: `vpb` stays live while `VPB_LOCK` is held.
            let real = unsafe { (*vpb).RealDevice };
            (!real.is_null()).then(|| {
                // SAFETY: `real` is a live OB `DEVICE_TYPE` object pinned by `vpb` under `VPB_LOCK`.
                unsafe { object::object::ObRef::<DEVICE_OBJECT>::new_typed(real) }
            })
        }
    };
    let Some(real) = real else {
        // SAFETY: non-null `disk_device` is writable per caller contract.
        unsafe { disk_device.write_unaligned(core::ptr::null_mut()) };
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: non-null `disk_device` is writable per caller contract.
    unsafe { disk_device.write_unaligned(real.into_typed_raw()) };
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
        let target_view = unsafe { DevPtr::from_raw(target) };
        // SAFETY: `source` is a live `DEVICE_OBJECT` under `DATABASE`.
        let source_view = unsafe { DevPtr::from_raw(source) };
        let need = target_view.stack_size();
        if source_view.stack_size() < need {
            source_view.set_stack_size(need);
            let mut cur = source_view.attached_device();
            let mut size = need;
            while !cur.is_null() {
                size = size.saturating_add(1);
                // SAFETY: `cur` is a live `DEVICE_OBJECT` on `source`'s stack under `DATABASE`.
                let cur_view = unsafe { DevPtr::from_raw(cur) };
                if cur_view.stack_size() < size {
                    cur_view.set_stack_size(size);
                }
                cur = cur_view.attached_device();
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
    let dev_view = unsafe { DevPtr::from_raw(device) };
    let existing = dev_view.timer().cast::<IoTimerBlock>();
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
    let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(size_of::<IoTimerBlock>(), TAG_IO_TIMER)
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let raw = block.as_mut_ptr().cast::<IoTimerBlock>();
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
    // SAFETY: `device` is a live `DEVICE_OBJECT` and `block` is an initialized `IoTimerBlock`.
    unsafe { dev_view.set_timer(block.into_raw().cast()) };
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
    let block = unsafe { DevPtr::from_raw(device) }
        .timer()
        .cast::<IoTimerBlock>();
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
    let block = unsafe { DevPtr::from_raw(device) }
        .timer()
        .cast::<IoTimerBlock>();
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
