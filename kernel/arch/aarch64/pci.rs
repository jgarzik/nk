//! PCI configuration ports: arm64 has no I/O ports, so there are none,
//! and configuration space is reached through memory alone.

/// The configuration ports, of which there are none: a type with no
/// values.
///
/// # Invariants
/// - Uninhabited on aarch64; no instance can exist.
pub(crate) enum PciPorts {}

impl PciPorts {
    /// Whether this architecture implements legacy PCI/I/O port space.
    pub(crate) const SUPPORTED: bool = false;

    /// No legacy PCI configuration I/O ports exist on aarch64.
    ///
    /// # Safety
    /// Mirrors x86-64's `PciPorts::new` contract.
    pub(crate) const unsafe fn new() -> Option<Self> {
        None
    }

    pub(crate) fn read(&mut self, _address: u32, _lane: u32, _width: u8) -> u32 {
        match *self {}
    }

    pub(crate) fn write(&mut self, _address: u32, _lane: u32, _width: u8, _value: u32) {
        match *self {}
    }
}

/// The I/O ports firmware's AML code must not touch: this machine has
/// no I/O ports.
pub(crate) const AML_FORBIDDEN_PORTS: &[(u32, u32, u32, bool)] = &[];

/// Read an I/O port: this machine has none.
///
/// # Safety
/// None is needed: nothing is read.
pub(crate) unsafe fn port_read(_port: u16, _bytes: u32) -> Option<u32> {
    None
}

/// Write an I/O port: this machine has none.
///
/// # Safety
/// None is needed: nothing is written.
pub(crate) unsafe fn port_write(_port: u16, _bytes: u32, _value: u32) -> bool {
    false
}
