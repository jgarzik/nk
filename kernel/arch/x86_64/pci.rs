//! The PCI configuration ports: configuration mechanism #1 of the
//! [PCI Local Bus Specification](https://pcisig.com/specifications). An
//! address written to port `0xCF8` selects a 32-bit register of one
//! function; ports `0xCFC` to `0xCFF` are then its four bytes.

use core::arch::asm;

const ADDRESS: u16 = 0xCF8;
const DATA: u16 = 0xCFC;

/// Non-`Copy` capability for PC PCI configuration mechanism #1 ports
/// (`0xCF8`/`0xCFC..=0xCFF`). Stored inside `hal::pci::CONFIG` so exclusive
/// `&mut self` access enforces index/data serialization by construction.
///
/// # Invariants
/// - At most one `PciPorts` instance exists machine-wide, owned by
///   `hal::pci::CONFIG` so `0xCF8`/`0xCFC` transactions are never interleaved.
pub(crate) struct PciPorts {
    _private: (),
}

impl PciPorts {
    /// Whether this architecture implements legacy PCI/I/O port space.
    pub(crate) const SUPPORTED: bool = true;

    /// Mint the singleton PCI configuration port capability on x86-64.
    ///
    /// # Safety
    /// Must be called at most once to initialize the lock-owned
    /// `hal::pci::CONFIG` state; concurrent unserialized use of `0xCF8`/`0xCFC`
    /// corrupts PCI configuration transactions.
    pub(crate) const unsafe fn new() -> Option<Self> {
        Some(Self { _private: () })
    }

    /// Read `width` bytes (1, 2 or 4) from byte `lane` of the register
    /// `address` selects.
    pub(crate) fn read(&mut self, address: u32, lane: u32, width: u8) -> u32 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "PCI config byte lane is 0..=3 within a 32-bit register"
        )]
        let port = DATA + lane as u16;
        // SAFETY: PC PCI config address port (`0xCF8`), exclusively borrowed via
        // `&mut self`; port access touches no memory.
        unsafe {
            asm!("out dx, eax", in("dx") ADDRESS, in("eax") address, options(nomem, nostack));
        }
        match width {
            1 => {
                let value: u8;
                // SAFETY: PC PCI config data port (`0xCFC..=0xCFF`), exclusively borrowed
                // via `&mut self`; port access touches no memory.
                unsafe {
                    asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack));
                }
                u32::from(value)
            }
            2 => {
                let value: u16;
                // SAFETY: PC PCI config data port (`0xCFC..=0xCFF`), exclusively borrowed
                // via `&mut self`; port access touches no memory.
                unsafe {
                    asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack));
                }
                u32::from(value)
            }
            _ => {
                let value: u32;
                // SAFETY: PC PCI config data port (`0xCFC..=0xCFF`), exclusively borrowed
                // via `&mut self`; port access touches no memory.
                unsafe {
                    asm!("in eax, dx", in("dx") port, out("eax") value, options(nomem, nostack));
                }
                value
            }
        }
    }

    /// Write `width` bytes of `value` to byte `lane` of the register
    /// `address` selects.
    pub(crate) fn write(&mut self, address: u32, lane: u32, width: u8, value: u32) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "PCI config byte lane is 0..=3 within a 32-bit register"
        )]
        let port = DATA + lane as u16;
        // SAFETY: PC PCI config address port (`0xCF8`), exclusively borrowed via
        // `&mut self`; port access touches no memory.
        unsafe {
            asm!("out dx, eax", in("dx") ADDRESS, in("eax") address, options(nomem, nostack));
        }
        match width {
            1 => {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "8-bit PCI config write intentionally sends the low byte of value"
                )]
                let byte = value as u8;
                // SAFETY: PC PCI config data port (`0xCFC..=0xCFF`), exclusively borrowed
                // via `&mut self`; port access touches no memory.
                unsafe {
                    asm!("out dx, al", in("dx") port, in("al") byte, options(nomem, nostack));
                }
            }
            2 => {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "16-bit PCI config write intentionally sends the low 16 bits of value"
                )]
                let word = value as u16;
                // SAFETY: PC PCI config data port (`0xCFC..=0xCFF`), exclusively borrowed
                // via `&mut self`; port access touches no memory.
                unsafe {
                    asm!("out dx, ax", in("dx") port, in("ax") word, options(nomem, nostack));
                }
            }
            _ => {
                // SAFETY: PC PCI config data port (`0xCFC..=0xCFF`), exclusively borrowed
                // via `&mut self`; port access touches no memory.
                unsafe {
                    asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack));
                }
            }
        }
    }
}

/// The I/O ports firmware's AML code must not touch on a PC, as
/// Windows' HAL lists them for the ACPI driver: first port, how many,
/// whether the rule is for every version of the interpreter (1) or only
/// those AML written for old Windows gets (0), and whether accesses are
/// carried out for the AML by the HAL instead (the PCI configuration
/// ports). They are the interrupt controllers, timers, clock, DMA
/// controllers and their page registers, the edge/level registers and
/// the configuration ports.
pub(crate) const AML_FORBIDDEN_PORTS: &[(u32, u32, u32, bool)] = &[
    (0x00, 0x10, 1, false),
    (0x20, 0x02, 0, false),
    (0x40, 0x04, 1, false),
    (0x48, 0x04, 1, false),
    (0x70, 0x02, 1, false),
    (0x74, 0x03, 1, false),
    (0x81, 0x03, 1, false),
    (0x87, 0x01, 1, false),
    (0x89, 0x01, 1, false),
    (0x8A, 0x02, 1, false),
    (0x8F, 0x01, 1, false),
    (0x90, 0x02, 1, false),
    (0x93, 0x02, 1, false),
    (0x96, 0x02, 1, false),
    (0xA0, 0x02, 0, false),
    (0xC0, 0x20, 1, false),
    (0x4D0, 0x02, 0, false),
    (0xCF8, 0x08, 1, true),
];

/// Read `bytes` (1, 2 or 4) bytes from the I/O port `port`. `None` for
/// any other size.
///
/// # Safety
/// Reading the port has no effect the kernel's memory safety rests on:
/// the caller knows whose port it is.
pub(crate) unsafe fn port_read(port: u16, bytes: u32) -> Option<u32> {
    Some(match bytes {
        1 => {
            let value: u8;
            // SAFETY: caller guarantees reading `port` has no memory-safety effect;
            // port access touches no memory.
            unsafe { asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack)) };
            u32::from(value)
        }
        2 => {
            let value: u16;
            // SAFETY: caller guarantees reading `port` has no memory-safety effect;
            // port access touches no memory.
            unsafe { asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack)) };
            u32::from(value)
        }
        4 => {
            let value: u32;
            // SAFETY: caller guarantees reading `port` has no memory-safety effect;
            // port access touches no memory.
            unsafe { asm!("in eax, dx", in("dx") port, out("eax") value, options(nomem, nostack)) };
            value
        }
        _ => return None,
    })
}

/// Write the low `bytes` (1, 2 or 4) bytes of `value` to the I/O port
/// `port`. False for any other size.
///
/// # Safety
/// As [`port_read`], for a write.
pub(crate) unsafe fn port_write(port: u16, bytes: u32, value: u32) -> bool {
    match bytes {
        1 => {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "8-bit port write intentionally sends the low byte of value"
            )]
            let byte = value as u8;
            // SAFETY: caller guarantees writing `port` has no memory-safety effect;
            // port access touches no memory.
            unsafe {
                asm!("out dx, al", in("dx") port, in("al") byte, options(nomem, nostack));
            }
        }
        2 => {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "16-bit port write intentionally sends the low 16 bits of value"
            )]
            let word = value as u16;
            // SAFETY: caller guarantees writing `port` has no memory-safety effect;
            // port access touches no memory.
            unsafe {
                asm!("out dx, ax", in("dx") port, in("ax") word, options(nomem, nostack));
            }
        }
        // SAFETY: caller guarantees writing `port` has no memory-safety effect;
        // port access touches no memory.
        4 => unsafe {
            asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack));
        },
        _ => return false,
    }
    true
}
