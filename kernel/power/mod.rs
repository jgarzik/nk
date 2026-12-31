//! Power: what Microsoft's drivers ask of the power manager on a
//! machine that is on and stays on.
//!
//! The system is in S0 and every device in D0, always (`doc/design/power.md`). [`request`] makes the power requests a driver asks for,
//! [`setting`] keeps the registrations for power settings and for
//! coalescing, [`fx`] is the runtime power framework, [`action`] takes
//! a request to shut the system down, [`absent`]
//! answers for what a machine that never sleeps or hibernates does not
//! have. The rules are `crate::lib::power`'s.

#![allow(non_snake_case)]

pub(crate) mod action;
pub(crate) mod exports;
pub(crate) mod fx;
pub(crate) mod request;
pub(crate) mod setting;
pub(crate) mod syscalls;
pub(crate) mod umpo;

use crate::kcore::spinlock::{Rank, SpinLock};
use crate::lib::power::execution::{Demands, ES_CONTINUOUS};
use crate::lib::power::logging::{Logged, Reasons};
use crate::lib::power::request::Turns;
use crate::lib::power::setting::Registrations;
use crate::memory::pool::PoolBox;
use alloc::vec::Vec;
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::status::{NTSTATUS, STATUS_ACCESS_DENIED, STATUS_INVALID_PARAMETER};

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
    /// The execution states threads hold.
    demands: Demands,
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
        demands: Demands::new(),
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
pub(super) const SYSTEM_POWER_CAPABILITIES: i32 = 4;

/// `POWER_INFORMATION_LEVEL` `SystemBatteryState` (5): a 32-byte
/// `SystemPowerInformation`: how idle the system is (`SYSTEM_POWER_INFORMATION`).
pub(super) const SYSTEM_POWER_INFORMATION: i32 = 12;
/// `SystemExecutionState`: what the system's threads ask for, as a ULONG.
pub(super) const SYSTEM_EXECUTION_STATE: i32 = 16;

/// Give the running thread the execution state `new`; returns the one it had.
/// One that is not continuous only resets the idle timers, of which NK has
/// none, and leaves the thread's state as it was.
pub(crate) fn set_execution_state(new: u32) -> u32 {
    if new & ES_CONTINUOUS == 0 {
        return crate::kcore::thread::execution_state();
    }
    let old = crate::kcore::thread::swap_execution_state(new);
    POWER.lock().demands.change(old, new);
    old
}

/// The running thread is ending: drop what it asked for.
pub(crate) fn on_thread_exit() {
    set_execution_state(ES_CONTINUOUS);
}

/// The system's execution state.
fn execution_state() -> u32 {
    POWER.lock().demands.state()
}

/// `SYSTEM_BATTERY_STATE` structure (`AcOnLine = TRUE`, `BatteryPresent = FALSE`).
pub(super) const SYSTEM_BATTERY_STATE: i32 = 5;

/// `POWER_INFORMATION_LEVEL` `SystemPowerLoggingEntry`: a reason code
/// and the sleep states it rules out, two `ULONG`s, to be logged.
pub(super) const SYSTEM_POWER_LOGGING_ENTRY: i32 = 24;

/// `POWER_INFORMATION_LEVEL` `PlatformInformation`: a
/// `POWER_PLATFORM_INFORMATION`, one `BOOLEAN`, whether the platform
/// has an always-on, always-connected low-power idle state.
pub(super) const PLATFORM_INFORMATION: i32 = 66;

/// `POWER_INFORMATION_LEVEL` `PowerSettingNotificationName`: returns the
/// `WNF_STATE_NAME` (8 bytes) used to subscribe to a power setting GUID
/// (16- or 20-byte input buffer).
pub(super) const POWER_SETTING_NOTIFICATION_NAME: i32 = 58;

/// `POWER_INFORMATION_LEVEL` `PdcInvocation`: Power Dependency Coordinator
/// activation request (`pdc.sys` kernel-only registration); user-mode calls
/// return `STATUS_NOT_SUPPORTED`.
pub(super) const PDC_INVOCATION: i32 = 67;

/// `POWER_INFORMATION_LEVEL` `FirmwareTableInformationRegistered`: the
/// firmware's tables can be read now, so what the power manager takes
/// from them is to be read again.
pub(super) const FIRMWARE_TABLE_INFORMATION_REGISTERED: i32 = 69;

/// `POWER_INFORMATION_LEVEL` `PowerInformationInternal`: requests of
/// Windows' own components, told apart by the number the input starts
/// with.
pub(super) const INTERNAL: i32 = 87;

/// `POWER_INFORMATION_LEVEL` `QueryPotentialDripsConstraint`: whether
/// a device would keep the platform out of its low-power idle state.
pub(super) const QUERY_POTENTIAL_DRIPS_CONSTRAINT: i32 = 91;

/// The internal requests that set and clear a device's flags for the
/// platform's low-power idle state: the request number, padded to a
/// pointer, the device object, the flags.
pub(super) const INTERNAL_DRIPS_SET_DEVICE_FLAGS: u32 = 0x3A;
pub(super) const INTERNAL_DRIPS_CLEAR_DEVICE_FLAGS: u32 = 0x3B;
/// The bytes of input those two need.
pub(super) const INTERNAL_DRIPS_INPUT: u32 = 0x18;

/// The internal request for the sleep study helper's table of routines,
/// through which `pci.sys` and others report what keeps the machine
/// from sleeping.
pub(super) const INTERNAL_SLEEP_STUDY_ROUTINES: u32 = 0x3F;

pub(super) fn log_sleep_disabled(reason: u32, states: u32) -> Logged {
    POWER.lock().sleep_disabled.log(reason, states)
}

pub(super) fn session_power_false_flag_addr() -> usize {
    // ATOMIC(abi): constant zero PBOOLEAN address returned to Win32k SessionPowerInit
    static POWER_STATE_FALSE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    (&raw const POWER_STATE_FALSE).cast::<u8>() as usize
}

/// Kernel-only Directed DRIPS device-flag helper called by `power::syscalls::power_information`.
pub(super) fn drips_device_flags_for_kernel(
    rq: &crate::syscall::capture::Requestor<'_>,
    raw: &[u8],
    set: bool,
) -> NTSTATUS {
    if rq.is_user() {
        return STATUS_ACCESS_DENIED;
    }
    if raw.len() < INTERNAL_DRIPS_INPUT as usize {
        return STATUS_INVALID_PARAMETER;
    }
    let dev_addr = usize::try_from(u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]))
    .unwrap_or(0);
    let flags = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let device = core::ptr::with_exposed_provenance_mut::<DEVICE_OBJECT>(dev_addr);
    if device.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: kernel-mode caller's non-null device pointer is live.
    let dev = unsafe { crate::io::device::DevPtr::from_raw(device) };
    if set {
        request::drips_set_device_flags(&dev, flags)
    } else {
        request::drips_clear_device_flags(&dev, flags)
    }
}

#[cfg(feature = "selftest")]
/// For the self-tests.
pub(crate) fn test() -> Result<(), &'static str> {
    use nk_ntabi::status::{
        STATUS_BUFFER_TOO_SMALL, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_COLLISION, STATUS_SUCCESS,
    };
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
    exports::PoSetSystemState(0x3);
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
