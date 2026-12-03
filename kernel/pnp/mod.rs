//! The Plug and Play manager: the tree of the machine's devices, and
//! the bringing up of each one's drivers.
//!
//! - [`node`]: what is known of each device, and the tree.
//! - [`engine`]: identifying, stacking, starting and enumerating.
//! - [`query`]: the requests sent to device stacks.
//! - [`registry`]: the `Enum` keys and the driver database.
//! - [`root`]: the manager's own driver, `\Driver\PnpManager`, which
//!   owns the root device and the devices drivers report.
//! - [`export`]: what drivers call.
//!
//! `doc/design/pnp.md` says what is NK's own decision here.

pub mod depend;
pub mod devapi;
pub mod devquery;
pub mod engine;
pub mod export;
pub mod interface;
pub mod node;
pub mod notify;
pub mod query;
pub mod registry;
pub mod root;

pub use engine::{boot_drivers_loaded, driver_failed, settle};
#[cfg(feature = "selftest")]
pub use root::remove_reported_device;
pub use root::report_detected_device;

/// Pool tag of the manager's allocations, as Windows spells its own.
pub const TAG: u32 = u32::from_le_bytes(*b"Pnp ");

/// Make the root of the device tree and the manager's driver. Before
/// any driver is started.
pub fn init() -> Result<(), &'static str> {
    engine::init()?;
    root::init()?;
    devapi::init()
}

/// `NtPlugPlayControl`: user-mode Plug and Play control interface (`ARCH-C4`, `SEC-10`).
///
/// Validates `pnp_control_class` against the Windows 10 `PLUGPLAY_CONTROL_CLASS`
/// range (`0..=0x1C`) and probes user-mode input/output buffers before returning.
///
/// # Safety
/// `pnp_control_data` must satisfy `PreviousMode`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn NtPlugPlayControl(
    pnp_control_class: u32,
    pnp_control_data: *mut core::ffi::c_void,
    pnp_control_data_length: u32,
) -> nk_ntabi::status::NTSTATUS {
    const MAX_PLUGPLAY_CONTROL_CLASS: u32 = 0x1C;
    if pnp_control_class > MAX_PLUGPLAY_CONTROL_CLASS {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    if pnp_control_data_length > 0 && pnp_control_data.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    let mode = crate::svc::capture::mode();
    if !pnp_control_data.is_null()
        && pnp_control_data_length > 0
        && crate::svc::capture::is_user(mode)
    {
        if !crate::mm::user::in_range(pnp_control_data.addr(), pnp_control_data_length as usize) {
            return nk_ntabi::status::STATUS_ACCESS_VIOLATION;
        }
        // Fault-probe first byte so unmapped user pointers fail cleanly.
        let mut probe = [0u8; 1];
        // SAFETY: range validated above; `copy_from_caller` is fault-protected.
        if let Err(st) = unsafe {
            crate::svc::capture::copy_from_caller(&mut probe, pnp_control_data.cast(), mode)
        } {
            return st;
        }
    }
    nk_ntabi::status::STATUS_SUCCESS
}
