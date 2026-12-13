//! Power: what Microsoft's drivers ask of the power manager on a
//! machine that is on and stays on.
//!
//! The system is in S0 and every device in D0, always (`doc/design/power.md`). [`request`] makes the power requests a driver asks for,
//! [`setting`] keeps the registrations for power settings and for
//! coalescing, [`fx`] is the runtime power framework, [`action`] takes
//! a request to shut the system down, [`absent`]
//! answers for what a machine that never sleeps or hibernates does not
//! have. The rules are `nk_power`'s.

#![allow(non_snake_case)]

pub(crate) mod absent;
pub(crate) mod action;
pub(crate) mod fx;
pub(crate) mod request;
pub(crate) mod setting;
pub(crate) mod thermal;
pub(crate) mod umpo;

use crate::kcore::spinlock::{Rank, SpinLock};
use crate::memory::pool::PoolBox;
use alloc::vec::Vec;
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::status::{
    NTSTATUS, NtResult, NtSuccess, STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION,
    STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_COLLISION, STATUS_SUCCESS,
};
use nk_power::logging::{Logged, Reasons};
use nk_power::request::Turns;
use nk_power::setting::Registrations;

/// Pool tag of a device's power block.
const TAG_DOPE: u32 = u32::from_le_bytes(*b"Dope");

/// What the power manager keeps about a device, in the block
/// `DEVOBJ_EXTENSION.Dope` points to, which is where Windows keeps its
/// own (a `DEVICE_OBJECT_POWER_EXTENSION`, private to the kernel: no
/// driver reads it). Made when first needed, freed with the device
/// object. Read and written under [`POWER`].
struct Dope {
    /// The queries and sets of the device's power state asked for:
    /// the address of the request sent, and of those that wait. Kept
    /// in the block of the device at the bottom of the stack.
    turns: Turns<usize>,
    /// The flags `PoDirectedDripsSetDeviceFlags` has been given.
    drips_flags: u32,
    /// Whether the Plug and Play manager has begun to start the device
    /// (`fx::prepare_device`), and the registration its drivers made
    /// with the runtime power framework since, if any: the address of
    /// an `fx::Fx`. Kept in the block of the device at the bottom of
    /// the stack.
    fx_prepared: bool,
    fx: usize,
}

/// The power manager's records.
struct Power {
    /// The address of every request made for a driver that has not
    /// completed (`request::Request`).
    requests: Vec<usize>,
    /// Who is registered for which power setting.
    settings: Registrations,
    /// Whether a worker is making, or is queued to make, the calls
    /// owed to those registered.
    telling: bool,
    /// The coalescing callbacks registered.
    coalescing: Vec<setting::Coalescing>,
    /// How many coalescing registrations have been made.
    coalescing_made: usize,
    /// Every device registered with the runtime power framework (`fx::Fx`).
    fx: Vec<fx::FxPtr>,
    /// Those whose drivers are owed callbacks from a worker, oldest
    /// first, and whether a worker is making them or queued to.
    fx_work: Vec<fx::FxPtr>,
    fx_working: bool,
    /// Why sleep states cannot be entered, as logged.
    sleep_disabled: Reasons,
}

static POWER: SpinLock<Power> = SpinLock::new(
    Rank::TableLeaf,
    Power {
        requests: Vec::new(),
        settings: Registrations::new(),
        telling: false,
        coalescing: Vec::new(),
        coalescing_made: 0,
        fx: Vec::new(),
        fx_work: Vec::new(),
        fx_working: false,
        sleep_disabled: Reasons::new(),
    },
);

/// Whether `dev` has a PnP `DeviceNode` attached to its `DEVOBJ_EXTENSION`.
pub(super) fn has_device_node(dev: &crate::io::device::DevPtr<'_>) -> bool {
    let device = dev.as_ptr();
    // SAFETY: `dev` guarantees `device` is a live `DEVICE_OBJECT` for this borrow.
    let ext = unsafe { (*device).DeviceObjectExtension };
    // SAFETY: `ext` is the live `DEVOBJ_EXTENSION` of `device`.
    !unsafe { (*ext).DeviceNode }.is_null()
}

/// Read `dev->DeviceObjectExtension->Dope` as `*mut Dope` without allocating.
/// The caller holds [`POWER`], which `_power` witnesses.
fn existing_dope(_power: &Power, dev: &crate::io::device::DevPtr<'_>) -> *mut Dope {
    let device = dev.as_ptr();
    // SAFETY: `dev` guarantees `device` is a live `DEVICE_OBJECT` for this borrow.
    let ext = unsafe { (*device).DeviceObjectExtension };
    // SAFETY: `ext` is the live `DEVOBJ_EXTENSION` of `device`, and `Dope` is owned by `POWER`.
    unsafe { (*ext).Dope }.cast::<Dope>()
}

/// The power block of `dev`, made if it has none; null if there is
/// no memory for one. The caller holds [`POWER`], which `_power` witnesses.
fn dope(_power: &mut Power, dev: &crate::io::device::DevPtr<'_>) -> *mut Dope {
    let device = dev.as_ptr();
    // SAFETY: `dev` guarantees `device` is a live `DEVICE_OBJECT` for this borrow.
    let ext = unsafe { (*device).DeviceObjectExtension };
    let slot = ext
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(nk_ntabi::io::DEVOBJ_EXTENSION, Dope))
        .cast::<*mut core::ffi::c_void>();
    // SAFETY: `ext` is the live `DEVOBJ_EXTENSION` of `device`, and `Dope` is owned by `POWER`.
    let mut block = unsafe { slot.read() }.cast::<Dope>();
    if block.is_null()
        && let Ok(fresh) = PoolBox::try_new(
            TAG_DOPE,
            Dope {
                turns: Turns::new(),
                drips_flags: 0,
                fx_prepared: false,
                fx: 0,
            },
        )
    {
        block = fresh.into_raw();
        // SAFETY: `slot` is `device`'s `DEVOBJ_EXTENSION.Dope`, mutated exclusively under `POWER`.
        unsafe { slot.write(block.cast()) };
    }
    block
}

/// A device object's memory is going: free its power block. Windows
/// frees its own as the device is deleted (`PoRunDownDeviceObject`).
///
/// # Safety
/// `device` is a device object nothing refers to any more.
pub(crate) unsafe fn run_down(device: *mut DEVICE_OBJECT) {
    let block = {
        let _power = POWER.lock();
        // SAFETY: `device` is the dying `DEVICE_OBJECT` being torn down.
        let extension = unsafe { (*device).DeviceObjectExtension };
        if extension.is_null() {
            return;
        }
        let slot = extension
            .cast::<u8>()
            .wrapping_add(core::mem::offset_of!(nk_ntabi::io::DEVOBJ_EXTENSION, Dope))
            .cast::<*mut core::ffi::c_void>();
        // SAFETY: `extension` is live during device teardown and `POWER` owns `Dope`.
        unsafe { slot.replace(core::ptr::null_mut()) }.cast::<Dope>()
    };
    if !block.is_null() {
        // SAFETY: `block` came from `PoolBox::<Dope>::into_raw` in `dope` and is now detached.
        drop(unsafe { PoolBox::<Dope>::from_raw(block) });
    }
}

/// `POWER_INFORMATION_LEVEL` `SystemPowerCapabilities` (4): a 76-byte
/// `SYSTEM_POWER_CAPABILITIES` structure describing the machine's sleep
/// and wake capabilities. NK supports S5 (shutdown) and stays working (S0).
const SYSTEM_POWER_CAPABILITIES: i32 = 4;

/// `POWER_INFORMATION_LEVEL` `SystemBatteryState` (5): a 32-byte
/// `SYSTEM_BATTERY_STATE` structure (`AcOnLine = TRUE`, `BatteryPresent = FALSE`).
const SYSTEM_BATTERY_STATE: i32 = 5;

/// `POWER_INFORMATION_LEVEL` `SystemPowerLoggingEntry`: a reason code
/// and the sleep states it rules out, two `ULONG`s, to be logged.
const SYSTEM_POWER_LOGGING_ENTRY: i32 = 24;

/// `POWER_INFORMATION_LEVEL` `PlatformInformation`: a
/// `POWER_PLATFORM_INFORMATION`, one `BOOLEAN`, whether the platform
/// has an always-on, always-connected low-power idle state.
const PLATFORM_INFORMATION: i32 = 66;

/// `POWER_INFORMATION_LEVEL` `PowerSettingNotificationName`: returns the
/// `WNF_STATE_NAME` (8 bytes) used to subscribe to a power setting GUID
/// (16- or 20-byte input buffer).
const POWER_SETTING_NOTIFICATION_NAME: i32 = 58;

/// `POWER_INFORMATION_LEVEL` `PdcInvocation`: Power Dependency Coordinator
/// activation request (`pdc.sys` kernel-only registration); user-mode calls
/// return `STATUS_NOT_SUPPORTED`.
const PDC_INVOCATION: i32 = 67;

/// `POWER_INFORMATION_LEVEL` `FirmwareTableInformationRegistered`: the
/// firmware's tables can be read now, so what the power manager takes
/// from them is to be read again.
const FIRMWARE_TABLE_INFORMATION_REGISTERED: i32 = 69;

/// `POWER_INFORMATION_LEVEL` `PowerInformationInternal`: requests of
/// Windows' own components, told apart by the number the input starts
/// with.
const INTERNAL: i32 = 87;

/// `POWER_INFORMATION_LEVEL` `QueryPotentialDripsConstraint`: whether
/// a device would keep the platform out of its low-power idle state.
const QUERY_POTENTIAL_DRIPS_CONSTRAINT: i32 = 91;

/// The internal requests that set and clear a device's flags for the
/// platform's low-power idle state: the request number, padded to a
/// pointer, the device object, the flags.
const INTERNAL_DRIPS_SET_DEVICE_FLAGS: u32 = 0x3A;
const INTERNAL_DRIPS_CLEAR_DEVICE_FLAGS: u32 = 0x3B;
/// The bytes of input those two need.
const INTERNAL_DRIPS_INPUT: u32 = 0x18;

/// The internal request for the sleep study helper's table of routines,
/// through which `pci.sys` and others report what keeps the machine
/// from sleeping.
const INTERNAL_SLEEP_STUDY_ROUTINES: u32 = 0x3F;

/// [`ZwPowerInformation`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwpowerinformation):
/// read or set power information of one level.
///
/// `SystemPowerLoggingEntry` records the reason and the states it
/// rules out; a reason logged before is refused with
/// `STATUS_OBJECT_NAME_COLLISION`. NK never sleeps, so nothing reads
/// the record but the self-tests.
///
/// `PlatformInformation` is answered: NK has no low-power idle state,
/// so the platform is not always on, always connected.
///
/// `FirmwareTableInformationRegistered` succeeds with nothing to do:
/// what Windows reads again from the firmware's tables is whether the
/// platform has the low-power idle state, which it then turns off
/// when it runs as Windows PE; NK's platform never has it.
///
/// `QueryPotentialDripsConstraint` fails with `STATUS_NOT_SUPPORTED`,
/// Windows' answer on a platform without the low-power idle state,
/// given before it looks at the buffers.
///
/// The internal requests that set and clear a device's flags for that
/// state go to `PoDirectedDripsSetDeviceFlags` and its counterpart.
///
/// The internal request for the sleep study helper's routines fails
/// with `STATUS_NOT_SUPPORTED`. Windows always has the helper and
/// answers with its table; NK has no sleep study, and the callers have
/// a path for a request that fails, on which they report nothing.
///
/// Any other level, or internal request, stops the system naming it.
pub(crate) fn power_information(
    rq: &crate::syscall::capture::Requestor<'_>,
    level: i32,
    input: crate::syscall::capture::UserInBuf<'_>,
    input_length: u32,
    mut output: crate::syscall::capture::UserOutBuf<'_>,
    output_length: u32,
) -> NtResult {
    let is_user = rq.is_user();
    // As the pinned kernel: a null buffer has no length.
    let input_length = if input.is_null() { 0 } else { input_length };
    let output_length = if output.is_null() { 0 } else { output_length };
    if is_user {
        if input_length > 0 {
            input.probe_read(input_length as usize, 1)?;
        }
        if output_length > 0 {
            output.probe_read(output_length as usize, 1)?;
        }
    }
    // Helper to zero `output[..output_length]` safely under `rq` without
    // allocating unbounded pool memory or looping over multi-GiB user requests.
    let zero_output = |dst: &mut crate::syscall::capture::UserOutBuf<'_>, len: u32| -> NtResult {
        const MAX_ZERO_LEN: u32 = 64 * 1024;
        if dst.is_null() || len == 0 {
            return Ok(NtSuccess::SUCCESS);
        }
        if is_user && len > MAX_ZERO_LEN {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        const CHUNK: usize = 4096;
        let zeros = [0u8; CHUNK];
        let mut off = 0usize;
        let total = len as usize;
        while off < total {
            let n = (total - off).min(CHUNK);
            if dst.addr().checked_add(off).is_none() {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
            }
            dst.write_slice_at(off, &zeros[..n])?;
            off += n;
        }
        Ok(NtSuccess::SUCCESS)
    };
    match level {
        SYSTEM_POWER_CAPABILITIES => {
            const CAPS_SIZE: u32 = 76;
            if output_length < CAPS_SIZE {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let mut caps = [0u8; CAPS_SIZE as usize];
            caps[7] = 1; // SystemS5 = TRUE
            caps[68..72].copy_from_slice(&1u32.to_le_bytes()); // MinDeviceWakeState = PowerSystemWorking
            output.copy_from_slice(&caps)?;
            Ok(NtSuccess::SUCCESS)
        }
        SYSTEM_BATTERY_STATE => {
            const BATT_SIZE: u32 = 32;
            if output_length < BATT_SIZE {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let mut batt = [0u8; BATT_SIZE as usize];
            batt[0] = 1; // AcOnLine = TRUE, BatteryPresent = FALSE
            output.copy_from_slice(&batt)?;
            Ok(NtSuccess::SUCCESS)
        }
        SYSTEM_POWER_LOGGING_ENTRY => {
            if is_user
                && !crate::security::access::has_privilege_id(
                    nk_security::token::SE_TCB_PRIVILEGE,
                    rq,
                )
            {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            if input_length == 0 || output_length != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if input_length < 8 {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let mut raw = [0u8; 8];
            input.copy_to_slice(&mut raw)?;
            let reason = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let states = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            match POWER.lock().sleep_disabled.log(reason, states) {
                Logged::Recorded => Ok(NtSuccess::SUCCESS),
                Logged::Already => Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_COLLISION)),
                Logged::NoMemory => Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)),
            }
        }
        PLATFORM_INFORMATION => {
            if output_length < 1 {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            output.write(0u8)?;
            Ok(NtSuccess::SUCCESS)
        }
        POWER_SETTING_NOTIFICATION_NAME => {
            if input_length < 16 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if output_length < 8 {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let mut guid = [0u8; 16];
            input.copy_to_slice(&mut guid)?;
            let name = crate::executive::wnf::get_or_create_power_setting_state(guid, is_user)?;
            output.write(name)?;
            Ok(NtSuccess::SUCCESS)
        }
        // Level 59 (`GetPowerSettingValue` / power setting query): accept GUID
        // input and zero caller's output buffer (AC/S0 defaults).
        59 => {
            if input.is_null() || input_length < 16 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            zero_output(&mut output, output_length)
        }
        FIRMWARE_TABLE_INFORMATION_REGISTERED => {
            if input_length != 0 || output_length != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            Ok(NtSuccess::SUCCESS)
        }
        PDC_INVOCATION if !is_user && input_length >= 16 => {
            // `pdc.sys` registers with the power manager in two kernel-only calls:
            // phase 0 (`output_length == 160`) receives the 20-slot kernel PDC
            // callback table; phase 1 (`output_length == 0`) commits activation.
            // NK stays in S0/D0 with no Modern Standby / DRIPS transitions, so
            // kernel PDC callbacks succeed without changing platform power state.
            extern "C" fn pdc_noop() -> NTSTATUS {
                STATUS_SUCCESS
            }
            if output_length == 160 {
                if output.is_null() {
                    return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
                }
                let p = pdc_noop as *const () as usize;
                for i in 0..20 {
                    output.write_at(i * core::mem::size_of::<usize>(), p)?;
                }
                Ok(NtSuccess::SUCCESS)
            } else if output_length == 0 {
                Ok(NtSuccess::SUCCESS)
            } else {
                Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
            }
        }
        PDC_INVOCATION | QUERY_POTENTIAL_DRIPS_CONSTRAINT => {
            Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
        }
        // Level 41 (`SessionPowerInit` / Win32k power init): kernel-only!
        // Returns raw kernel `PBOOLEAN` pointers to Win32k; must never be
        // exposed to `UserMode`.
        41 => {
            if is_user {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            // ATOMIC(abi): constant zero PBOOLEAN address returned to Win32k SessionPowerInit
            static POWER_STATE_FALSE: core::sync::atomic::AtomicU8 =
                core::sync::atomic::AtomicU8::new(0);
            if output.is_null() || output_length < 0x10 {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            zero_output(&mut output, output_length)?;
            let flag_ptr = (&raw const POWER_STATE_FALSE).cast::<u8>() as usize;
            output.write_at(0, flag_ptr)?;
            output.write_at(core::mem::size_of::<usize>(), flag_ptr)?;
            Ok(NtSuccess::SUCCESS)
        }
        // Win32k / display / winlogon session power levels (`LastWakeTime` = 15,
        // `SessionLockState` = 28, `SessionDisplayState` = 42,
        // `UserPresence` = 47, `MonitorRequestReason` = 61/71,
        // `SessionPowerInit` = 63, `SystemHiberbootState` = 64,
        // `PlatformRole`/`WakeTimerList` = 65, `SystemPowerStateNotifyHandler` = 79,
        // `PowerRequestAction`/`ScreenOff`/session notifications = 29, 36, 53, 62, 75, 76, 81):
        // NK keeps the display powered on in S0; accept notifications and zero any output.
        15 | 28 | 29 | 36 | 42 | 47 | 53 | 61 | 62 | 63 | 64 | 65 | 68 | 71 | 75 | 76 | 79 | 81 => {
            zero_output(&mut output, output_length)
        }
        // `SystemReserveHiberFile` (8) / `MonitorCapabilities` (30) /
        // `PowerSettingNotificationName` (31) / `PowerMonitorInvocation` (94, 95): not present.
        8 | 30 | 31 | 94 | 95 => Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED)),
        INTERNAL => {
            if input_length < 8 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            // Single-fetch up to `INTERNAL_DRIPS_INPUT` bytes so `request`,
            // `device`, and `flags` all come from one snapshot.
            let cap = (input_length as usize).min(INTERNAL_DRIPS_INPUT as usize);
            let raw = input.capture_bytes(cap)?;
            let request = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            match request {
                INTERNAL_DRIPS_SET_DEVICE_FLAGS | INTERNAL_DRIPS_CLEAR_DEVICE_FLAGS => {
                    if is_user {
                        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
                    }
                    if raw.len() < INTERNAL_DRIPS_INPUT as usize {
                        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
                    }
                    let device = core::ptr::with_exposed_provenance_mut::<DEVICE_OBJECT>(
                        usize::try_from(u64::from_le_bytes([
                            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
                        ]))
                        .unwrap_or(0),
                    );
                    let flags = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
                    let st = if device.is_null() {
                        STATUS_INVALID_PARAMETER
                    } else {
                        // SAFETY: kernel-mode caller's non-null device pointer is live.
                        let dev = unsafe { crate::io::device::DevPtr::from_raw(device) };
                        if request == INTERNAL_DRIPS_SET_DEVICE_FLAGS {
                            request::drips_set_device_flags(&dev, flags)
                        } else {
                            request::drips_clear_device_flags(&dev, flags)
                        }
                    };
                    NtSuccess::from_status(st)
                }
                // `PowerInternalAcpiInterfaceRegister` (0x00): `acpiex.sys`
                // registers its ACPI extension callback table (kernel-only).
                0x00 => {
                    if is_user {
                        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
                    }
                    zero_output(&mut output, output_length)
                }
                // Win32k / Winlogon / UMPO session, brightness, and absence-prediction
                // internal power queries/notifications (0x2, 0x4, 0x10..=0x1e):
                // NK stays in S0 with display on; accept and zero any output buffer.
                0x02 | 0x04 | 0x10..=0x1E => zero_output(&mut output, output_length),
                INTERNAL_SLEEP_STUDY_ROUTINES
                | 0x1F // PowerInternalBootStatGet
                | 0x20 // PowerInternalBootStatSet
                | 0x22 // PowerInternalBootStatCheckIntegrity
                | 0x23 // PowerInternalBootStatRestoreDefaults
                | 0x26 // PowerInternalBootStatUnlock
                => Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED)),
                request if is_user => {
                    if crate::debug::trace_miss() {
                        crate::debug::print(format_args!(
                            "po: NtPowerInformation(INTERNAL, req={request:#x}) unimplemented for user\n"
                        ));
                    }
                    Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
                }
                request => crate::debug::bugcheck(format_args!(
                    "ZwPowerInformation: NK does not implement internal request {request:#x}"
                )),
            }
        }
        _ if is_user => {
            if crate::debug::trace_miss() {
                crate::debug::print(format_args!(
                    "po: NtPowerInformation(level={level}) unimplemented for user\n"
                ));
            }
            Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
        }
        _ => crate::debug::bugcheck(format_args!(
            "ZwPowerInformation: NK does not implement information level {level}"
        )),
    }
}

#[cfg(feature = "selftest")]
/// For the self-tests.
pub(crate) fn test() -> Result<(), &'static str> {
    let mut platform = 0xFFu8;
    // SAFETY: a local of the size given.
    let status = unsafe {
        crate::syscall::zw::ZwPowerInformation(
            PLATFORM_INFORMATION,
            core::ptr::null_mut(),
            0,
            (&raw mut platform).cast(),
            1,
        )
    };
    if status != STATUS_SUCCESS || platform != 0 {
        return Err("the platform was not reported as one without low-power idle");
    }
    // SAFETY: no buffer, and a length that says so.
    let status = unsafe {
        crate::syscall::zw::ZwPowerInformation(
            PLATFORM_INFORMATION,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    if status != STATUS_BUFFER_TOO_SMALL {
        return Err("a buffer too small for the answer was not refused");
    }
    let mut caps = [0u8; 76];
    // SAFETY: local buffer of exact `SYSTEM_POWER_CAPABILITIES` size.
    let status = unsafe {
        crate::syscall::zw::ZwPowerInformation(
            SYSTEM_POWER_CAPABILITIES,
            core::ptr::null_mut(),
            0,
            caps.as_mut_ptr().cast(),
            u32::try_from(caps.len()).unwrap_or(0),
        )
    };
    if status != STATUS_SUCCESS
        || caps[7] != 1
        || u32::from_le_bytes([caps[68], caps[69], caps[70], caps[71]]) != 1
    {
        return Err("SystemPowerCapabilities did not report S5 and Working min-wake");
    }
    let mut request = [INTERNAL_SLEEP_STUDY_ROUTINES, 0];
    let mut routines = 0usize;
    // SAFETY: locals of the sizes given.
    let status = unsafe {
        crate::syscall::zw::ZwPowerInformation(
            INTERNAL,
            request.as_mut_ptr().cast(),
            8,
            (&raw mut routines).cast(),
            8,
        )
    };
    if status != STATUS_NOT_SUPPORTED || routines != 0 {
        return Err("the sleep study helper's routines were not refused");
    }
    // SAFETY: an internal request with no input.
    let status = unsafe {
        crate::syscall::zw::ZwPowerInformation(
            INTERNAL,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    if status != STATUS_INVALID_PARAMETER {
        return Err("an internal request that names no request was not refused");
    }

    // A reason no driver logs, ruling out S1 and S4.
    const REASON: u32 = 0x4E4B_0001;
    let mut entry = [REASON, 0x9];
    let null = core::ptr::null_mut::<core::ffi::c_void>();
    let mut log = |length: u32, output: *mut core::ffi::c_void, output_length: u32| {
        // SAFETY: a local of at least the length given.
        unsafe {
            crate::syscall::zw::ZwPowerInformation(
                SYSTEM_POWER_LOGGING_ENTRY,
                entry.as_mut_ptr().cast(),
                length,
                output,
                output_length,
            )
        }
    };
    if log(0, null, 0) != STATUS_INVALID_PARAMETER
        || log(8, (&raw mut platform).cast(), 1) != STATUS_INVALID_PARAMETER
        || log(4, null, 0) != STATUS_BUFFER_TOO_SMALL
    {
        return Err("a malformed logging entry was not refused as Windows refuses it");
    }
    let first = log(8, null, 0);
    let recorded = POWER.lock().sleep_disabled.states(REASON);
    let second = log(8, null, 0);
    POWER.lock().sleep_disabled.forget(REASON);
    if first != STATUS_SUCCESS || recorded != Some(0x9) {
        return Err("a reason sleep is disabled was not recorded");
    }
    if second != STATUS_OBJECT_NAME_COLLISION {
        return Err("a reason was logged twice");
    }

    let mut simple = |level: i32, length: u32| {
        // SAFETY: a local of at least the length given, and no output.
        unsafe {
            crate::syscall::zw::ZwPowerInformation(
                level,
                entry.as_mut_ptr().cast(),
                length,
                null,
                0,
            )
        }
    };
    if simple(FIRMWARE_TABLE_INFORMATION_REGISTERED, 0) != STATUS_SUCCESS
        || simple(FIRMWARE_TABLE_INFORMATION_REGISTERED, 8) != STATUS_INVALID_PARAMETER
    {
        return Err(
            "the notice that firmware tables can be read was not taken as Windows takes it",
        );
    }
    if simple(QUERY_POTENTIAL_DRIPS_CONSTRAINT, 8) != STATUS_NOT_SUPPORTED {
        return Err("a low-power idle constraint was answered for a platform without the state");
    }
    if crate::export::resolve(b"ntoskrnl.exe", b"PoSetSystemState").is_none() {
        return Err("PoSetSystemState is not exported by ntoskrnl.exe");
    }
    absent::PoSetSystemState(0x3);
    Ok(())
}

#[cfg(feature = "selftest")]
/// For the self-tests: the internal request to set (else clear) a
/// device's flags for the low-power idle state, made as `storport.sys`
/// makes it, with `length` bytes of input.
///
/// # Safety
/// `device` is null or a live device object.
pub(crate) unsafe fn test_drips(
    set: bool,
    device: *mut DEVICE_OBJECT,
    flags: u32,
    length: u32,
) -> NTSTATUS {
    let request = if set {
        INTERNAL_DRIPS_SET_DEVICE_FLAGS
    } else {
        INTERNAL_DRIPS_CLEAR_DEVICE_FLAGS
    };
    let mut input = [u64::from(request), device as u64, u64::from(flags)];
    // SAFETY: a local of three pointers; the device per the contract.
    unsafe {
        crate::syscall::zw::ZwPowerInformation(
            INTERNAL,
            input.as_mut_ptr().cast(),
            length,
            core::ptr::null_mut(),
            0,
        )
    }
}

/// `NtSetThreadExecutionState`: record per-thread display/system stay-awake state
/// (`ARCH-C4`).
pub(crate) fn set_thread_execution_state(
    _rq: &crate::syscall::capture::Requestor<'_>,
    new_flags: u32,
    previous_flags: crate::syscall::capture::UserOut<'_, u32>,
) -> NtResult {
    let prev = crate::kcore::thread::swap_execution_state(new_flags);
    previous_flags.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}
