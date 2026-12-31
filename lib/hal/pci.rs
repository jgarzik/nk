//! PCI configuration space: how a function is named, how a request for
//! some of its bytes is cut into register accesses, and what the bus-data
//! routines answer.
//!
//! [`HalGetBusDataByOffset`](https://learn.microsoft.com/en-us/previous-versions/windows/hardware/drivers/ff546599(v=vs.85))
//! names a function by a bus number and a `PCI_SLOT_NUMBER`.

/// One function of one device: where configuration space is addressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    /// PCI segment group.
    pub segment: u16,
    pub bus: u8,
    /// 0 to 31.
    pub device: u8,
    /// 0 to 7.
    pub function: u8,
}

impl Function {
    /// The function the HAL's ACPI table's configuration routines are
    /// asked for: `bus` holds the segment above its low byte, and
    /// `slot` is a `PCI_SLOT_NUMBER`, the device in its low five bits
    /// and the function in the next three.
    pub const fn from_interface(bus: u32, slot: u32) -> Self {
        Self {
            segment: (bus >> 8) as u16,
            bus: bus as u8,
            device: (slot & 0x1F) as u8,
            function: (slot >> 5 & 7) as u8,
        }
    }

    /// Function 0 of the same device, which says whether the device has
    /// other functions.
    pub const fn first(self) -> Self {
        Self {
            function: 0,
            ..self
        }
    }
}

/// `BUS_DATA_TYPE` `PCIConfiguration`.
pub const PCI_CONFIGURATION: u32 = 4;
/// `PCI_INVALID_VENDORID`: what the vendor register reads where there is
/// no function.
pub const INVALID_VENDOR: u16 = 0xFFFF;
/// Offset of the header-type register, and its multi-function bit.
pub const HEADER_TYPE: u32 = 0x0E;
pub const MULTI_FUNCTION: u8 = 0x80;

/// Bytes of configuration space reachable through the configuration
/// ports, and through memory (ECAM).
pub const PORT_SPACE: u32 = 0x100;
pub const ECAM_SPACE: u32 = 0x1000;

/// The device and function a `PCI_SLOT_NUMBER` names: device in bits 0-4,
/// function in bits 5-7. The other bits are reserved and not looked at.
pub const fn slot(slot_number: u32) -> (u8, u8) {
    ((slot_number & 0x1F) as u8, (slot_number >> 5 & 7) as u8)
}

/// The `PCI_SLOT_NUMBER` of a device and function.
#[cfg(any(test, feature = "selftest"))]
pub const fn slot_number(device: u8, function: u8) -> u32 {
    (device as u32 & 0x1F) | (function as u32 & 7) << 5
}

/// The segment group and bus a bus-data routine's `BusNumber` names: the
/// bus in the low eight bits and the segment in the sixteen above them.
/// That is NK's reading for machines with more than one segment; with
/// one, `BusNumber` is the bus, as documented.
pub const fn bus_number(bus_number: u32) -> (u16, u8) {
    ((bus_number >> 8) as u16, bus_number as u8)
}

/// What is written to port `0xCF8` to select the 32-bit register holding
/// `offset` of a function, for an access through port `0xCFC`
/// (configuration mechanism #1). `None` for an offset the mechanism
/// cannot reach or a device or function number out of range.
pub const fn port_address(bus: u8, device: u8, function: u8, offset: u32) -> Option<u32> {
    if device >= 32 || function >= 8 || offset >= PORT_SPACE {
        return None;
    }
    Some(
        1 << 31
            | (bus as u32) << 16
            | (device as u32) << 11
            | (function as u32) << 8
            | offset & 0xFC,
    )
}

/// One register access: `width` bytes (1, 2 or 4) at `offset`, which is a
/// multiple of `width`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    pub offset: u32,
    pub width: u8,
}

/// Cut `len` bytes at `offset` into register accesses, each as wide as
/// its alignment and what is left allow: configuration registers are
/// read and written whole where the request covers them whole, and never
/// across a 32-bit boundary.
pub fn pieces(offset: u32, len: u32) -> impl Iterator<Item = Piece> {
    let (mut at, end) = (offset, offset.saturating_add(len));
    core::iter::from_fn(move || {
        if at >= end {
            return None;
        }
        let width = [4u32, 2, 1]
            .into_iter()
            .find(|w| at.is_multiple_of(*w) && end - at >= *w)?;
        let piece = Piece {
            offset: at,
            width: width as u8,
        };
        at += width;
        Some(piece)
    })
}

/// How many of the `length` bytes asked for at `offset` lie in a
/// configuration space of `space` bytes.
pub const fn within(offset: u32, length: u32, space: u32) -> u32 {
    if offset >= space {
        0
    } else if length > space - offset {
        space - offset
    } else {
        length
    }
}

/// How many bytes a read of `length` bytes at `offset` returns where no
/// function answers: those of the vendor register, which reads
/// [`INVALID_VENDOR`], that the request covers. A read of the header from
/// its start so returns 2, the documented answer for an empty slot.
pub const fn absent_read(offset: u32, length: u32) -> u32 {
    within(offset, length, 2)
}

/// Whether a function is there, given the vendor register it reads and,
/// for a function other than 0, the header type of function 0: a device
/// that does not say it has several functions has only function 0, even
/// if it answers for the others.
pub const fn present(function: u8, vendor: u16, first_header_type: u8) -> bool {
    vendor != INVALID_VENDOR && (function == 0 || first_header_type & MULTI_FUNCTION != 0)
}

/// Decoded PCI-to-PCI bridge (Type 1 header) bus numbers and address windows.
#[cfg(any(test, feature = "selftest"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeWindows {
    pub primary_bus: u8,
    pub secondary_bus: u8,
    pub subordinate_bus: u8,
    /// Inclusive I/O port window `[base, limit]`, when enabled (`base <= limit`).
    pub io: Option<(u32, u32)>,
    /// Inclusive 32-bit non-prefetchable MMIO window `[base, limit]`, when enabled.
    pub mem: Option<(u64, u64)>,
    /// Inclusive 32/64-bit prefetchable MMIO window `[base, limit]`, when enabled.
    pub pref_mem: Option<(u64, u64)>,
}

#[cfg(any(test, feature = "selftest"))]
impl BridgeWindows {
    /// Parse PCI-to-PCI bridge bus numbers and forwarding windows from at least
    /// the first `0x34` bytes of a Type 1 configuration header. Returns `None`
    /// if the buffer is too short or the header type (low 7 bits of `0x0E`) is
    /// not `1`.
    #[cfg(any(test, feature = "selftest"))]
    pub fn parse_type1(config: &[u8]) -> Option<Self> {
        if config.len() < 0x34 || (config[HEADER_TYPE as usize] & 0x7F) != 1 {
            return None;
        }
        let u16_at = |off: usize| u16::from_le_bytes([config[off], config[off + 1]]);
        let u32_at = |off: usize| {
            u32::from_le_bytes([
                config[off],
                config[off + 1],
                config[off + 2],
                config[off + 3],
            ])
        };

        let primary_bus = config[0x18];
        let secondary_bus = config[0x19];
        let subordinate_bus = config[0x1A];

        // I/O Base (0x1C) / I/O Limit (0x1D); upper 16 bits at 0x30/0x32 when 32-bit I/O (low nibble == 1).
        let io_base_lo = config[0x1C];
        let io_limit_lo = config[0x1D];
        let io_32 = (io_base_lo & 0x0F) == 1 && (io_limit_lo & 0x0F) == 1;
        let io_base = (u32::from(io_base_lo & 0xF0) << 8)
            | if io_32 {
                u32::from(u16_at(0x30)) << 16
            } else {
                0
            };
        let io_limit = (u32::from(io_limit_lo & 0xF0) << 8)
            | 0x0FFF
            | if io_32 {
                u32::from(u16_at(0x32)) << 16
            } else {
                0
            };
        let io = (io_base <= io_limit).then_some((io_base, io_limit));

        // Non-prefetchable Memory Base (0x20) / Limit (0x22), 1 MiB granularity.
        let mem_base = u64::from(u16_at(0x20) & 0xFFF0) << 16;
        let mem_limit = (u64::from(u16_at(0x22) & 0xFFF0) << 16) | 0x000F_FFFF;
        let mem = (mem_base <= mem_limit).then_some((mem_base, mem_limit));

        // Prefetchable Memory Base (0x24) / Limit (0x26), optional upper 32 bits at 0x28 / 0x2C.
        let pref_base_lo = u16_at(0x24);
        let pref_limit_lo = u16_at(0x26);
        let pref_64 = (pref_base_lo & 0x0F) == 1 && (pref_limit_lo & 0x0F) == 1;
        let pref_base = (u64::from(pref_base_lo & 0xFFF0) << 16)
            | if pref_64 {
                u64::from(u32_at(0x28)) << 32
            } else {
                0
            };
        let pref_limit = (u64::from(pref_limit_lo & 0xFFF0) << 16)
            | 0x000F_FFFF
            | if pref_64 {
                u64::from(u32_at(0x2C)) << 32
            } else {
                0
            };
        let pref_mem = (pref_base <= pref_limit).then_some((pref_base, pref_limit));

        Some(Self {
            primary_bus,
            secondary_bus,
            subordinate_bus,
            io,
            mem,
            pref_mem,
        })
    }

    /// Whether `bus` falls within `[secondary_bus, subordinate_bus]`.
    #[cfg(test)]
    pub const fn covers_bus(&self, bus: u8) -> bool {
        self.secondary_bus != 0 && bus >= self.secondary_bus && bus <= self.subordinate_bus
    }

    /// Whether the MMIO range `[start, start + len - 1]` lies completely inside
    /// either the non-prefetchable or prefetchable bridge window.
    #[cfg(any(test, feature = "selftest"))]
    pub const fn contains_mmio(&self, start: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        let Some(end) = start.checked_add(len - 1) else {
            return false;
        };
        if let Some((b, l)) = self.mem
            && start >= b
            && end <= l
        {
            return true;
        }
        if let Some((b, l)) = self.pref_mem
            && start >= b
            && end <= l
        {
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interface_names_a_function_by_bus_and_slot() {
        assert_eq!(
            Function::from_interface(0x0000_0203, 0xFF),
            Function {
                segment: 2,
                bus: 3,
                device: 31,
                function: 7
            }
        );
        // 00:1f.2, and bits of the slot number above the function.
        assert_eq!(
            Function::from_interface(0, 0xFFFF_FF00 | 2 << 5 | 0x1F),
            Function {
                segment: 0,
                bus: 0,
                device: 31,
                function: 2
            }
        );
    }

    #[test]
    fn a_slot_number_holds_device_and_function() {
        assert_eq!(slot(0), (0, 0));
        // 00:1f.2
        assert_eq!(slot(0x5F), (0x1F, 2));
        assert_eq!(slot_number(0x1F, 2), 0x5F);
        assert_eq!(slot(0xFF), (31, 7));
        // Reserved bits are not looked at.
        assert_eq!(slot(0xFFFF_FF00 | 0x23), (3, 1));
        for device in 0..32 {
            for function in 0..8 {
                assert_eq!(slot(slot_number(device, function)), (device, function));
            }
        }
    }

    #[test]
    fn a_bus_number_holds_the_segment_above_the_bus() {
        assert_eq!(bus_number(0), (0, 0));
        assert_eq!(bus_number(0xFF), (0, 0xFF));
        assert_eq!(bus_number(0x0123), (1, 0x23));
        assert_eq!(bus_number(0x00FF_FFFF), (0xFFFF, 0xFF));
    }

    #[test]
    fn the_port_address_selects_a_32_bit_register() {
        assert_eq!(port_address(0, 0, 0, 0), Some(0x8000_0000));
        // 00:1f.2, the interrupt line register: its dword is 0x3C.
        assert_eq!(port_address(0, 0x1F, 2, 0x3C), Some(0x8000_FA3C));
        assert_eq!(port_address(0, 0x1F, 2, 0x3D), Some(0x8000_FA3C));
        assert_eq!(port_address(0, 0x1F, 2, 0x3F), Some(0x8000_FA3C));
        assert_eq!(port_address(0xFF, 31, 7, 0xFF), Some(0x80FF_FFFC));
        assert_eq!(port_address(0, 0, 0, 0x100), None);
        assert_eq!(port_address(0, 32, 0, 0), None);
        assert_eq!(port_address(0, 0, 8, 0), None);
    }

    fn cut(offset: u32, len: u32) -> Vec<(u32, u8)> {
        pieces(offset, len).map(|p| (p.offset, p.width)).collect()
    }

    #[test]
    fn a_request_is_cut_into_whole_registers() {
        assert_eq!(cut(0, 4), [(0, 4)]);
        assert_eq!(cut(0, 2), [(0, 2)]);
        assert_eq!(cut(0x3C, 1), [(0x3C, 1)]);
        assert_eq!(cut(0, 8), [(0, 4), (4, 4)]);
        // Unaligned ends: bytes and words up to the boundary, then whole.
        assert_eq!(cut(1, 7), [(1, 1), (2, 2), (4, 4)]);
        assert_eq!(cut(3, 6), [(3, 1), (4, 4), (8, 1)]);
        assert_eq!(cut(2, 5), [(2, 2), (4, 2), (6, 1)]);
        assert_eq!(cut(5, 2), [(5, 1), (6, 1)]);
        assert_eq!(cut(7, 0), []);
        // Every byte once, in order, never across a dword.
        for offset in 0..9 {
            for len in 0..13 {
                let mut at = offset;
                for (o, w) in cut(offset, len) {
                    assert_eq!(o, at);
                    assert_eq!(o % u32::from(w), 0);
                    assert_eq!(o / 4, (o + u32::from(w) - 1) / 4);
                    at += u32::from(w);
                }
                assert_eq!(at, offset + len);
            }
        }
        // A length that would overflow ends at the top, without a panic.
        assert_eq!(pieces(u32::MAX - 1, 8).count(), 1);
    }

    #[test]
    fn a_request_is_held_to_the_configuration_space() {
        assert_eq!(within(0, 256, PORT_SPACE), 256);
        assert_eq!(within(0, 4096, PORT_SPACE), 256);
        assert_eq!(within(0xFC, 8, PORT_SPACE), 4);
        assert_eq!(within(0x100, 4, PORT_SPACE), 0);
        assert_eq!(within(0x100, 4, ECAM_SPACE), 4);
        assert_eq!(within(0xFFF, 4, ECAM_SPACE), 1);
        assert_eq!(within(u32::MAX, u32::MAX, ECAM_SPACE), 0);
        assert_eq!(within(8, 0, ECAM_SPACE), 0);
    }

    #[test]
    fn an_empty_slot_reads_as_the_invalid_vendor() {
        assert_eq!(absent_read(0, 256), 2);
        assert_eq!(absent_read(0, 2), 2);
        assert_eq!(absent_read(0, 1), 1);
        assert_eq!(absent_read(1, 4), 1);
        assert_eq!(absent_read(2, 4), 0);
        assert_eq!(absent_read(0x40, 4), 0);
    }

    #[test]
    fn a_function_is_there_if_it_answers_and_its_device_admits_it() {
        assert!(present(0, 0x8086, 0));
        assert!(!present(0, INVALID_VENDOR, 0));
        assert!(present(2, 0x8086, 0x80));
        assert!(!present(2, 0x8086, 0x00), "a single-function device");
        assert!(!present(2, INVALID_VENDOR, 0x80));
        let f = Function {
            segment: 1,
            bus: 2,
            device: 3,
            function: 4,
        };
        assert_eq!(f.first().function, 0);
        assert_eq!(
            (f.first().segment, f.first().bus, f.first().device),
            (1, 2, 3)
        );
    }

    #[test]
    fn type1_bridge_windows_decode_bus_io_mem_and_pref64() {
        let mut cfg = [0u8; 0x34];
        // Type 0 header or short buffer -> None.
        assert_eq!(BridgeWindows::parse_type1(&cfg[..0x20]), None);
        assert_eq!(BridgeWindows::parse_type1(&cfg), None);

        // Type 1 multi-function bridge: primary=0, secondary=1, subordinate=3.
        cfg[HEADER_TYPE as usize] = MULTI_FUNCTION | 1;
        cfg[0x18] = 0;
        cfg[0x19] = 1;
        cfg[0x1A] = 3;
        // 32-bit I/O window: 0x0001_2000..=0x0001_3FFF.
        cfg[0x1C] = 0x21;
        cfg[0x1D] = 0x31;
        cfg[0x30..0x32].copy_from_slice(&0x0001u16.to_le_bytes());
        cfg[0x32..0x34].copy_from_slice(&0x0001u16.to_le_bytes());
        // 32-bit MMIO window: 0xFE80_0000..=0xFE9F_FFFF.
        cfg[0x20..0x22].copy_from_slice(&0xFE80u16.to_le_bytes());
        cfg[0x22..0x24].copy_from_slice(&0xFE90u16.to_le_bytes());
        // 64-bit prefetchable window: 0x0000_0008_0000_0000..=0x0000_0008_003F_FFFF.
        cfg[0x24..0x26].copy_from_slice(&0x0001u16.to_le_bytes());
        cfg[0x26..0x28].copy_from_slice(&0x0031u16.to_le_bytes());
        cfg[0x28..0x2C].copy_from_slice(&0x0000_0008u32.to_le_bytes());
        cfg[0x2C..0x30].copy_from_slice(&0x0000_0008u32.to_le_bytes());

        let w = BridgeWindows::parse_type1(&cfg).unwrap();
        assert_eq!(
            (w.primary_bus, w.secondary_bus, w.subordinate_bus),
            (0, 1, 3)
        );
        assert_eq!(w.io, Some((0x0001_2000, 0x0001_3FFF)));
        assert_eq!(w.mem, Some((0xFE80_0000, 0xFE9F_FFFF)));
        assert_eq!(
            w.pref_mem,
            Some((0x0000_0008_0000_0000, 0x0000_0008_003F_FFFF))
        );
        assert!(w.covers_bus(1));
        assert!(w.covers_bus(3));
        assert!(!w.covers_bus(0));
        assert!(!w.covers_bus(4));
        assert!(w.contains_mmio(0xFE80_0000, 0x4000));
        assert!(w.contains_mmio(0x0000_0008_0010_0000, 0x1_0000));
        assert!(!w.contains_mmio(0xFE80_0000, 0));
        assert!(!w.contains_mmio(u64::MAX, 4));
        assert!(!w.contains_mmio(0xFEA0_0000, 0x1000));

        // Disabled windows (base > limit) and 16-bit I/O + 32-bit prefetchable decode.
        let mut cfg2 = [0u8; 0x34];
        cfg2[HEADER_TYPE as usize] = 1;
        cfg2[0x1C] = 0x40; // 16-bit I/O 0x4000..=0x4FFF
        cfg2[0x1D] = 0x40;
        cfg2[0x20..0x22].copy_from_slice(&0xFFF0u16.to_le_bytes()); // disabled mem
        cfg2[0x22..0x24].copy_from_slice(&0x0000u16.to_le_bytes());
        cfg2[0x24..0x26].copy_from_slice(&0xF000u16.to_le_bytes()); // 32-bit pref 0xF000_0000..=0xF00F_FFFF
        cfg2[0x26..0x28].copy_from_slice(&0xF000u16.to_le_bytes());
        let w2 = BridgeWindows::parse_type1(&cfg2).unwrap();
        assert_eq!(w2.io, Some((0x4000, 0x4FFF)));
        assert_eq!(w2.mem, None);
        assert_eq!(w2.pref_mem, Some((0xF000_0000, 0xF00F_FFFF)));
        assert!(!w2.covers_bus(0));
    }
}
