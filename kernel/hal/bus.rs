//! The HAL as a bus driver: `\Driver\ACPI_HAL`.
//!
//! As on Windows, the HAL reports a device of its own to the Plug and
//! Play manager (`ROOT\ACPI_HAL\0000`), attaches a device to it, and
//! reports one child on that device's bus: `ACPI_HAL\PNP0C08\0`, the
//! device the ACPI driver is the function driver of. Everything else
//! in the machine is found below that one.
//!
//! What the two devices answer is what the pinned kernel's HAL answers
//! (`HalpDispatchPnp` and the routines it calls); what Windows' HAL
//! answers and NK's does not is listed at `pdo_pnp`.

use crate::arch;
use crate::io::{device, driver, irp};
use crate::memory::pool;
use crate::pnp::root::{complete, complete_unchanged, pool_string, relations_of_raw};
use nk_kcore::BootOncePtr;
use nk_ntabi::io::*;
use nk_ntabi::pnp::*;
use nk_ntabi::status::*;
use nk_pnp::resources::{IoDescriptor, IoList, Partial, Requirements, ResourceList};

/// The service name of the HAL's driver, as Windows names it.
const SERVICE: &str = "ACPI_HAL";
/// `FILE_DEVICE_BUS_EXTENDER`.
const FILE_DEVICE_BUS_EXTENDER: u32 = 0x2A;
/// `PNPBus`, and "no bus number".
const PNP_BUS: u32 = 15;
const NO_BUS: u32 = u32::MAX;
/// `CmResourceShareDeviceExclusive`.
const DEVICE_EXCLUSIVE: u8 = 1;

/// What the child answers for its device and hardware identifiers, and
/// for its instance.
const CHILD_IDS: &str = "ACPI_HAL\\PNP0C08\0*PNP0C08\0";
const CHILD_INSTANCE: &str = "0";

/// Which of the HAL's devices a device object is.
#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The HAL's device on top of the reported physical device.
    Function = 1,
    /// The child: the ACPI driver's physical device.
    Child = 2,
}

/// The extension of the HAL's devices.
#[repr(C)]
struct Extension {
    kind: Kind,
    /// For the function device: what it is attached to.
    lower: *mut DEVICE_OBJECT,
}

/// The physical device the HAL reported, and its child.
static REPORTED: BootOncePtr<DEVICE_OBJECT> = BootOncePtr::new();
static CHILD: BootOncePtr<DEVICE_OBJECT> = BootOncePtr::new();

/// Whether `pdo` is the device the HAL reported: its child's interrupt
/// resources are vectors as they stand, not lines to translate.
pub(crate) fn is_hal_device(pdo: usize) -> bool {
    pdo != 0 && pdo == REPORTED.get_or_null() as usize
}

/// The requirements of the ACPI driver's device: one exclusive
/// interrupt per number the architecture's HAL offers.
fn child_requirements() -> Option<Requirements> {
    let runs = arch::acpi_device_interrupts();
    if runs.is_empty() {
        return None;
    }
    let descriptors = runs
        .iter()
        .flat_map(|(first, count)| *first..*first + *count)
        .map(|number| IoDescriptor::interrupt(0, DEVICE_EXCLUSIVE, 0, number, number))
        .collect();
    Some(Requirements {
        interface: PNP_BUS,
        bus: NO_BUS,
        slot: 0,
        lists: alloc::vec![IoList {
            version: 1,
            revision: 1,
            descriptors,
        }],
    })
}

/// Its boot configuration: the same interrupts, each at the IRQL its
/// number has as a vector (`HalpQueryResources`), for any processor.
fn child_resources() -> Option<ResourceList> {
    let requirements = child_requirements()?;
    let partials = requirements.lists[0]
        .descriptors
        .iter()
        .filter_map(|descriptor| {
            let wanted = descriptor.wanted()?;
            let vector = u32::try_from(wanted.minimum).ok()?;
            // What the reference Windows recorded (`LogConf\BootConfig`):
            // a number above the vectors has the lowest device IRQL.
            let level = if vector <= 0xFF {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "vector <= 0xFF so vector >> 4 <= 0xF, which fits in u16"
                )]
                {
                    (vector >> 4) as u16
                }
            } else {
                3
            };
            Some(Partial::interrupt(
                DEVICE_EXCLUSIVE,
                0,
                level,
                0,
                vector,
                u64::MAX,
            ))
        })
        .collect();
    Some(ResourceList::of(PNP_BUS, NO_BUS, partials))
}

/// `bytes` in a pool block the receiver frees; zero without memory.
fn pool_bytes(bytes: &[u8]) -> usize {
    let Ok(mut block) = pool::PoolBlock::try_alloc(bytes.len(), crate::pnp::TAG) else {
        return 0;
    };
    // SAFETY: a fresh block of that length.
    unsafe {
        block
            .as_mut_ptr()
            .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
    }
    block.into_raw() as usize
}

/// Complete `request` with what `answer` allocated, or for want of
/// memory.
///
/// # Safety
/// `request` is an IRP its caller owns.
unsafe fn complete_with(request: *mut IRP, answer: usize) -> NTSTATUS {
    let (status, info) = match answer {
        0 => (STATUS_INSUFFICIENT_RESOURCES, 0),
        answer => (STATUS_SUCCESS, answer),
    };
    // SAFETY: `request` is an IRP owned by `complete_with`'s caller.
    unsafe { complete(request, status, info) }
}

/// The child's answers. Windows' HAL also hands out three interfaces
/// from here (`GUID_BUS_INTERFACE_STANDARD`, the ACPI CMOS interface,
/// the DMA cache-coherency interface): NK's hands out none, and a
/// query for one comes back as it was sent.
///
/// # Safety
/// `request` is a Plug and Play IRP at the HAL's location.
unsafe fn pdo_pnp(request: *mut IRP) -> NTSTATUS {
    enum Action {
        Complete(NTSTATUS, usize),
        CompleteWith(usize),
        Unchanged,
    }
    // SAFETY: `request` is a valid PnP IRP owned by `pdo_pnp`'s caller.
    let location = unsafe { (*request).CurrentStackLocation };
    // SAFETY: `location` is the active `IO_STACK_LOCATION` for `request`.
    let loc = unsafe { location.read() };
    let parameters = loc.Parameters;
    let wide = |text: &str| {
        text.encode_utf16()
            .chain([0])
            .collect::<alloc::vec::Vec<u16>>()
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IO_STACK_LOCATION.Parameters[0] carries a 32-bit PnP enum in its low 32 bits"
    )]
    let param0_u32 = parameters[0] as u32;
    let action = match loc.MinorFunction {
        IRP_MN_QUERY_ID => match param0_u32 {
            // One string serves both: the device identifier is the
            // first of the hardware identifiers.
            BUS_QUERY_DEVICE_ID | BUS_QUERY_HARDWARE_IDS => {
                Action::CompleteWith(pool_string(&wide(CHILD_IDS)))
            }
            BUS_QUERY_INSTANCE_ID => Action::CompleteWith(pool_string(&wide(CHILD_INSTANCE))),
            _ => Action::Unchanged,
        },
        IRP_MN_QUERY_CAPABILITIES => {
            let capabilities = parameters[0] as *mut DEVICE_CAPABILITIES;
            // SAFETY: `IRP_MN_QUERY_CAPABILITIES` supplies a readable/writable `DEVICE_CAPABILITIES` in `Parameters[0]`.
            let mut caps = unsafe { capabilities.read_unaligned() };
            if caps.Version != 1 {
                Action::Unchanged
            } else {
                // Unique and silently installed; not lockable,
                // ejectable, removable, a dock, or usable raw. D0 while
                // the system works, D3 when it hibernates or shuts down.
                const CLEARED: u32 = DEVICE_CAPABILITY_LOCK_SUPPORTED
                    | DEVICE_CAPABILITY_EJECT_SUPPORTED
                    | DEVICE_CAPABILITY_REMOVABLE
                    | DEVICE_CAPABILITY_DOCK_DEVICE
                    | DEVICE_CAPABILITY_RAW_DEVICE_OK;
                caps.Flags = (caps.Flags & !CLEARED)
                    | DEVICE_CAPABILITY_UNIQUE_ID
                    | DEVICE_CAPABILITY_SILENT_INSTALL;
                caps.Address = u32::MAX;
                caps.UINumber = u32::MAX;
                caps.DeviceState[POWER_SYSTEM_WORKING as usize] = POWER_DEVICE_D0;
                for state in [POWER_SYSTEM_HIBERNATE, POWER_SYSTEM_SHUTDOWN] {
                    caps.DeviceState[state as usize] = POWER_DEVICE_D3;
                }
                caps.D1Latency = 0;
                caps.D2Latency = 0;
                caps.D3Latency = 0;
                // SAFETY: `capabilities` is writable per the `IRP_MN_QUERY_CAPABILITIES` contract.
                unsafe { capabilities.write_unaligned(caps) };
                Action::Complete(STATUS_SUCCESS, 0)
            }
        }
        IRP_MN_QUERY_RESOURCE_REQUIREMENTS => match child_requirements() {
            Some(list) => Action::CompleteWith(pool_bytes(&list.to_bytes())),
            None => Action::Unchanged,
        },
        IRP_MN_QUERY_RESOURCES => match child_resources() {
            Some(list) => Action::CompleteWith(pool_bytes(&list.to_bytes())),
            None => Action::Unchanged,
        },
        IRP_MN_QUERY_DEVICE_RELATIONS => match param0_u32 {
            TARGET_DEVICE_RELATION => {
                let own = CHILD.get_or_null();
                // SAFETY: `own` is the live HAL child `DEVICE_OBJECT` initialized by `init`.
                Action::CompleteWith(unsafe { relations_of_raw(&[own]) })
            }
            _ => Action::Unchanged,
        },
        IRP_MN_START_DEVICE | IRP_MN_QUERY_PNP_DEVICE_STATE | IRP_MN_DEVICE_USAGE_NOTIFICATION => {
            // SAFETY: `request` is a valid PnP IRP whose `IoStatus.Information` is initialized.
            let information = unsafe { (*request).IoStatus.Information };
            Action::Complete(STATUS_SUCCESS, information)
        }
        _ => Action::Unchanged,
    };
    match action {
        Action::Complete(status, information) => {
            // SAFETY: `request` is owned by `pdo_pnp` and ready for completion.
            unsafe { complete(request, status, information) }
        }
        Action::CompleteWith(answer) => {
            // SAFETY: `request` is owned by `pdo_pnp` and ready for completion.
            unsafe { complete_with(request, answer) }
        }
        Action::Unchanged => {
            // SAFETY: `request` is owned by `pdo_pnp` and ready for unchanged completion.
            unsafe { complete_unchanged(request) }
        }
    }
}

/// The HAL's dispatch routine for Plug and Play requests.
///
/// # Safety
/// Called as a dispatch routine.
unsafe extern "C" fn dispatch_pnp(device: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    // SAFETY: `device` is one of the HAL's device objects created by `init`.
    let extension = unsafe { (*device).DeviceExtension }.cast::<Extension>();
    // SAFETY: `extension` was initialized with a valid `Extension` during `init`.
    let kind = unsafe { (*extension).kind };
    if kind == Kind::Child {
        // SAFETY: `request` is a live PnP IRP at the HAL child's stack location.
        return unsafe { pdo_pnp(request) };
    }
    // SAFETY: `request` is a live PnP IRP at the HAL function device's stack location.
    let location = unsafe { (*request).CurrentStackLocation };
    // SAFETY: `location` is the active `IO_STACK_LOCATION` for `request`.
    let loc = unsafe { location.read() };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IO_STACK_LOCATION.Parameters[0] carries a 32-bit PnP enum in its low 32 bits"
    )]
    let param0_u32 = loc.Parameters[0] as u32;
    let updated_info = match (loc.MinorFunction, param0_u32) {
        (IRP_MN_QUERY_DEVICE_RELATIONS, BUS_RELATIONS) => {
            let child = CHILD.get_or_null();
            // SAFETY: `child` is the live HAL child `DEVICE_OBJECT` initialized by `init`.
            match unsafe { relations_of_raw(&[child]) } {
                0 => Err(STATUS_INSUFFICIENT_RESOURCES),
                list => Ok(Some(list)),
            }
        }
        (IRP_MN_QUERY_ID, BUS_QUERY_HARDWARE_IDS) => {
            if let Some(id) = arch::hal_hardware_id() {
                let list: alloc::vec::Vec<u16> = id.encode_utf16().chain([0, 0]).collect();
                match pool_string(&list) {
                    0 => Err(STATUS_INSUFFICIENT_RESOURCES),
                    text => Ok(Some(text)),
                }
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    };
    match updated_info {
        Err(status) => {
            // SAFETY: `request` is owned by `dispatch_pnp` and ready for error completion.
            return unsafe { complete(request, status, 0) };
        }
        Ok(Some(info)) => {
            // SAFETY: `request` is a live PnP IRP exclusively owned by this dispatch routine.
            unsafe {
                (*request).IoStatus = IO_STATUS_BLOCK {
                    Status: STATUS_SUCCESS,
                    Information: info,
                };
            }
        }
        Ok(None) => {}
    }
    // SAFETY: `extension` is the HAL function device's extension and `request` is at its location.
    unsafe { pass_down(extension, request) }
}

/// Pass `request` to the device the HAL's function device is attached
/// to, without a location of its own (`IoSkipCurrentIrpStackLocation`).
///
/// # Safety
/// `extension` is the function device's; `request` is at its location.
unsafe fn pass_down(extension: *mut Extension, request: *mut IRP) -> NTSTATUS {
    // SAFETY: `request` is owned by `pass_down`'s caller; skipping this stack location increments `CurrentLocation`.
    unsafe { (*request).CurrentLocation += 1 };
    // SAFETY: `request` is owned by `pass_down`'s caller; reading `CurrentStackLocation` to advance by 1 slot.
    let next_location = unsafe { (*request).CurrentStackLocation }.wrapping_add(1);
    // SAFETY: `request` is owned by `pass_down`'s caller; updating `CurrentStackLocation` to skip this stack slot.
    unsafe { (*request).CurrentStackLocation = next_location };
    // SAFETY: `extension` is the function device's initialized `Extension`.
    let lower = unsafe { (*extension).lower };
    // SAFETY: `lower` is the attached lower device and `request` is prepared for `IoCallDriver`.
    unsafe { irp::call_driver(lower, request, &crate::kcore::seh::Guard::Nothing) }
}

/// The HAL's dispatch routine for power requests: the child has no
/// power state of its own, and the function device passes them on.
///
/// # Safety
/// Called as a dispatch routine.
unsafe extern "C" fn dispatch_power(device: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    // `PoStartNextPowerIrp` is a no-op since Vista.
    // SAFETY: `device` is one of the HAL's device objects created by `init`.
    let extension = unsafe { (*device).DeviceExtension }.cast::<Extension>();
    // SAFETY: `extension` was initialized with a valid `Extension` during `init`.
    let kind = unsafe { (*extension).kind };
    if kind == Kind::Child {
        // SAFETY: `request` is a live power IRP owned by `dispatch_power`.
        unsafe { complete_unchanged(request) }
    } else {
        // SAFETY: `extension` is the HAL function device's extension and `request` is at its location.
        unsafe { pass_down(extension, request) }
    }
}

/// Make the HAL's driver, report its device, attach to it, and make
/// the child. After the Plug and Play manager's root exists, before
/// any driver starts.
pub(crate) fn init() -> Result<(), &'static str> {
    let driver = driver::builtin(SERVICE, |object| {
        // SAFETY: `object` is the freshly created `DRIVER_OBJECT` being initialized by `driver::builtin`.
        unsafe {
            (*object).MajorFunction[usize::from(IRP_MJ_PNP)] =
                crate::kcore::seh::DriverFn::some(dispatch_pnp);
        }
        // SAFETY: `object` is the freshly created `DRIVER_OBJECT` being initialized by `driver::builtin`.
        unsafe {
            (*object).MajorFunction[usize::from(IRP_MJ_POWER)] =
                crate::kcore::seh::DriverFn::some(dispatch_power);
        }
    })
    .map_err(|_| "the HAL's driver object could not be made")?;
    let reported = crate::pnp::report_detected_device(SERVICE, Some("Internal"))
        .map_err(|_| "the HAL's device could not be reported")?;
    let make = |kind: Kind, characteristics: u32| -> Result<*mut DEVICE_OBJECT, &'static str> {
        let ext_size = u32::try_from(size_of::<Extension>())
            .map_err(|_| "a device of the HAL's could not be made")?;
        // SAFETY: `driver` was created by `driver::builtin` above.
        let Ok(made) = (unsafe {
            device::create_device(
                driver,
                ext_size,
                &[],
                FILE_DEVICE_BUS_EXTENDER,
                characteristics,
                false,
            )
        }) else {
            return Err("a device of the HAL's could not be made");
        };
        // SAFETY: `made` is the freshly created `DEVICE_OBJECT` with a `size_of::<Extension>()` extension.
        let ext = unsafe { (*made).DeviceExtension }.cast::<Extension>();
        // SAFETY: `ext` is uniquely owned and sized for `Extension`.
        unsafe {
            ext.write(Extension {
                kind,
                lower: core::ptr::null_mut(),
            });
        }
        Ok(made)
    };
    let function = make(Kind::Function, 0)?;
    let child = make(
        Kind::Child,
        crate::pnp::root::FILE_AUTOGENERATED_DEVICE_NAME,
    )?;
    // SAFETY: `function` is a live `DEVICE_OBJECT` created above.
    let fn_dev = unsafe { device::DevPtr::from_raw(function) };
    // SAFETY: `reported` is a live `DEVICE_OBJECT` reported by PnP above.
    let rep_dev = unsafe { device::DevPtr::from_raw(reported) };
    let lower = device::attach_to_stack(&fn_dev, &rep_dev);
    if lower.is_null() {
        return Err("the HAL's device could not be attached");
    }
    // SAFETY: `function` is a live `DEVICE_OBJECT` whose extension was initialized by `make`.
    let fn_ext = unsafe { (*function).DeviceExtension }.cast::<Extension>();
    // SAFETY: `fn_ext` is uniquely owned while `function` still has `DO_DEVICE_INITIALIZING` set.
    unsafe { (*fn_ext).lower = lower };
    // SAFETY: `function` is a live `DEVICE_OBJECT` created above.
    unsafe { device::clear_device_flags(function, DO_DEVICE_INITIALIZING) };
    // SAFETY: `child` is a live `DEVICE_OBJECT` created above.
    unsafe { device::clear_device_flags(child, DO_DEVICE_INITIALIZING) };
    REPORTED.init(reported);
    CHILD.init(child);
    Ok(())
}
