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

pub(crate) mod depend;
pub(crate) mod devapi;
pub(crate) mod devquery;
pub(crate) mod engine;
pub(crate) mod export;
pub(crate) mod exports;
pub(crate) mod interface;
pub(crate) mod node;
pub(crate) mod notify;
pub(crate) mod query;
pub(crate) mod registry;
pub(crate) mod root;
pub(crate) mod syscalls;

pub(crate) use engine::{boot_drivers_loaded, driver_failed, settle};
#[cfg(feature = "selftest")]
pub(crate) use root::remove_reported_device;
pub(crate) use root::report_detected_device;

/// Pool tag of the manager's allocations, as Windows spells its own.
pub(crate) const TAG: u32 = u32::from_le_bytes(*b"Pnp ");

/// Make the root of the device tree and the manager's driver. Before
/// any driver is started.
pub(crate) fn init() -> Result<(), &'static str> {
    engine::init()?;
    root::init()?;
    devapi::init()
}
