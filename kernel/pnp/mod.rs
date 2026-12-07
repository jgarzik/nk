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

/// `NtPlugPlayControl`: user-mode Plug and Play control interface (`ARCH-C4`).
///
/// Validates `pnp_control_class` against the Windows 10 `PLUGPLAY_CONTROL_CLASS`
/// range (`0..=0x1C`), probes user-mode in/out buffers, and returns
/// `STATUS_NOT_IMPLEMENTED` because PnP control classes are not yet implemented
/// (never faking `STATUS_SUCCESS`).
pub(crate) fn plug_play_control(
    rq: &crate::svc::capture::Requestor<'_>,
    pnp_control_class: u32,
    pnp_control_data: crate::svc::capture::UserInOutBuf<'_>,
    pnp_control_data_length: u32,
) -> nk_ntabi::status::NtResult {
    const MAX_PLUGPLAY_CONTROL_CLASS: u32 = 0x1C;
    if pnp_control_class > MAX_PLUGPLAY_CONTROL_CLASS {
        return Err(nk_ntabi::nt_err!(
            nk_ntabi::status::STATUS_INVALID_PARAMETER
        ));
    }
    if pnp_control_data_length > 0 && pnp_control_data.is_null() {
        return Err(nk_ntabi::nt_err!(
            nk_ntabi::status::STATUS_INVALID_PARAMETER
        ));
    }
    if !pnp_control_data.is_null() && pnp_control_data_length > 0 && rq.is_user() {
        if crate::mm::user::UserRange::new(
            pnp_control_data.addr(),
            pnp_control_data_length as usize,
        )
        .is_none()
        {
            return Err(nk_ntabi::nt_err!(nk_ntabi::status::STATUS_ACCESS_VIOLATION));
        }
        // Fault-probe first byte so unmapped user pointers fail cleanly.
        let mut probe = [0u8; 1];
        pnp_control_data
            .copy_to_slice_for_write(&mut probe)?
            .ignore("NtPlugPlayControl read-only fault probe; output buffer unused");
    }
    Err(nk_ntabi::nt_err!(nk_ntabi::status::STATUS_NOT_IMPLEMENTED))
}
