//! ACPI `_PRT` (PCI Routing Table) and PCI Interrupt Link `_CRS` parsing, plus
//! PCI-to-PCI bridge interrupt pin swizzling.
//!
//! Pure decoding of the `ACPI_EVAL_OUTPUT_BUFFER` returned by `acpi.sys` for
//! `IOCTL_ACPI_EVAL_METHOD("_PRT")` and `IOCTL_ACPI_EVAL_METHOD_EX("<link>._CRS")`,
//! kept here so the build host can test it directly.

use crate::lib::pnp::resources::{Partial, SHARE_SHARED, TYPE_INTERRUPT};
use alloc::string::String;
use alloc::vec::Vec;

/// `IOCTL_ACPI_EVAL_METHOD`: `CTL_CODE(FILE_DEVICE_ACPI, 0, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`.
pub const IOCTL_ACPI_EVAL_METHOD: u32 = 0x0032_C000;

/// `IOCTL_ACPI_EVAL_METHOD_EX`: `CTL_CODE(FILE_DEVICE_ACPI, 7, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`.
pub const IOCTL_ACPI_EVAL_METHOD_EX: u32 = 0x0032_C01C;

/// `ACPI_EVAL_INPUT_BUFFER_SIGNATURE` (`'AeiB'`).
pub const ACPI_EVAL_INPUT_BUFFER_SIGNATURE: u32 = u32::from_le_bytes(*b"AeiB");

/// `ACPI_EVAL_INPUT_BUFFER_SIGNATURE_EX` (`'AeiA'`).
pub const ACPI_EVAL_INPUT_BUFFER_SIGNATURE_EX: u32 = u32::from_le_bytes(*b"AeiA");

/// `ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE` (`'AeoB'`).
pub const ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE: u32 = u32::from_le_bytes(*b"AeoB");

/// `ACPI_METHOD_ARGUMENT.Type` values (`acpiioct.h`).
pub const ACPI_METHOD_ARGUMENT_INTEGER: u16 = 0;
pub const ACPI_METHOD_ARGUMENT_STRING: u16 = 1;
pub const ACPI_METHOD_ARGUMENT_BUFFER: u16 = 2;
pub const ACPI_METHOD_ARGUMENT_PACKAGE: u16 = 3;

/// `INTERFACE_TYPE::PCIBus`.
pub const INTERFACE_TYPE_PCI_BUS: u32 = 5;

/// A resolved PCI INTx route from an ACPI `_PRT` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrtRoute {
    /// Direct GSI (`Source == 0` or empty string).
    Direct(u32),
    /// Routed via an ACPI PCI Interrupt Link Device (`Source` = ACPI path/name,
    /// `index` = `SourceIndex` into its `_CRS` interrupt list).
    Link { source: String, index: u32 },
}

/// A decoded interrupt line from ACPI `_PRT` / `_CRS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrtIrq {
    pub gsi: u32,
    pub edge: bool,
    pub active_low: bool,
}

/// Build an `ACPI_EVAL_INPUT_BUFFER` for a zero-argument ACPI method (e.g. `*b"_PRT"`).
pub const fn eval_input(method: [u8; 4]) -> [u8; 8] {
    let sig = ACPI_EVAL_INPUT_BUFFER_SIGNATURE.to_le_bytes();
    [
        sig[0], sig[1], sig[2], sig[3], method[0], method[1], method[2], method[3],
    ]
}

/// Build an `ACPI_EVAL_INPUT_BUFFER_EX` (260 bytes: 4-byte `'AeiA'` signature +
/// 256-byte NUL-terminated path) for evaluating a relative ACPI method path such
/// as `"GSIH._CRS"`.
pub fn eval_input_ex(method_path: &str) -> Option<[u8; 260]> {
    let bytes = method_path.as_bytes();
    if bytes.is_empty() || bytes.len() >= 256 || bytes.contains(&0) {
        return None;
    }
    let mut buf = [0u8; 260];
    buf[0..4].copy_from_slice(&ACPI_EVAL_INPUT_BUFFER_SIGNATURE_EX.to_le_bytes());
    buf[4..4 + bytes.len()].copy_from_slice(bytes);
    Some(buf)
}

/// Read the total byte length reported in an `ACPI_EVAL_OUTPUT_BUFFER` header
/// (used both on success and on `STATUS_BUFFER_OVERFLOW`).
pub fn output_required_length(buf: &[u8]) -> Option<usize> {
    if buf.len() < 8 {
        return None;
    }
    let sig = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    if sig != ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE {
        return None;
    }
    let len = u32::from_le_bytes(buf[4..8].try_into().ok()?) as usize;
    (len >= 12).then_some(len)
}

/// Standard PCI-to-PCI bridge INTx pin swizzle (PCI Bridge Architecture Spec):
/// maps a 1-based child pin (`1..=4` for INTA#..INTD#) behind a bridge at
/// `device_slot` (`0..32`) to the 1-based pin on the parent bus.
pub const fn swizzle_pin(pci_pin: u8, device_slot: u8) -> Option<u8> {
    if !matches!(pci_pin, 1..=4) {
        return None;
    }
    Some((((pci_pin - 1).wrapping_add(device_slot)) & 3) + 1)
}

/// One decoded `ACPI_METHOD_ARGUMENT` slice and the offset of the next sibling.
struct Arg<'a> {
    kind: u16,
    data: &'a [u8],
    next: usize,
}

/// Decode one `ACPI_METHOD_ARGUMENT` at `offset` in `bytes`.
/// Per WDK `ACPI_METHOD_ARGUMENT_LENGTH(DataLength)`: `4 + max(4, DataLength)`.
fn next_arg(bytes: &[u8], offset: usize) -> Option<Arg<'_>> {
    let header = bytes.get(offset..offset + 4)?;
    let kind = u16::from_le_bytes([header[0], header[1]]);
    let data_len = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let step = 4usize.checked_add(data_len.max(4))?;
    let end = offset.checked_add(step)?;
    if end > bytes.len() {
        return None;
    }
    let data = &bytes[offset + 4..offset + 4 + data_len];
    Some(Arg {
        kind,
        data,
        next: end,
    })
}

/// Decode an `ACPI_METHOD_ARGUMENT_INTEGER` (4-byte or 8-byte little-endian).
fn arg_u64(arg: &Arg<'_>) -> Option<u64> {
    if arg.kind != ACPI_METHOD_ARGUMENT_INTEGER {
        return None;
    }
    match arg.data.len() {
        4 => Some(u64::from(u32::from_le_bytes(arg.data.try_into().ok()?))),
        8 => Some(u64::from_le_bytes(arg.data.try_into().ok()?)),
        _ => None,
    }
}

/// Look up the `_PRT` routing entry for `(device_slot, pci_pin)` in the
/// `ACPI_EVAL_OUTPUT_BUFFER` returned by `acpi.sys` for `_PRT`.
///
/// `device_slot` is the 5-bit PCI device number (`0..32`), and `pci_pin` is the
/// 1-based PCI configuration `InterruptPin` (`1` = INTA# .. `4` = INTD#).
pub fn lookup_route(output: &[u8], device_slot: u8, pci_pin: u8) -> Option<PrtRoute> {
    if !(1..=4).contains(&pci_pin) {
        return None;
    }
    let total_len = output_required_length(output)?;
    let bytes = output.get(..total_len.min(output.len()))?;
    let count = u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?) as usize;
    let target_pin = u64::from(pci_pin - 1);

    let mut offset = 12usize;
    for _ in 0..count {
        let entry = next_arg(bytes, offset)?;
        offset = entry.next;
        if entry.kind != ACPI_METHOD_ARGUMENT_PACKAGE {
            continue;
        }
        // Each `_PRT` package holds 4 arguments:
        // [0] Address     = (device << 16) | 0xFFFF
        // [1] Pin         = 0..3 (INTA#..INTD#)
        // [2] Source      = 0 or "" for direct GSI; link device name/path otherwise
        // [3] SourceIndex = GSI (direct) or index into link device `_CRS`
        let a0 = next_arg(entry.data, 0)?;
        let a1 = next_arg(entry.data, a0.next)?;
        let a2 = next_arg(entry.data, a1.next)?;
        let a3 = next_arg(entry.data, a2.next)?;

        let address = arg_u64(&a0)?;
        let pin = arg_u64(&a1)?;
        let slot = ((address >> 16) & 0x1F) as u8;
        if slot != device_slot || pin != target_pin {
            continue;
        }
        let index = u32::try_from(arg_u64(&a3)?).ok()?;
        return match a2.kind {
            ACPI_METHOD_ARGUMENT_INTEGER if arg_u64(&a2) == Some(0) => {
                Some(PrtRoute::Direct(index))
            }
            ACPI_METHOD_ARGUMENT_STRING => {
                let nul = a2
                    .data
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(a2.data.len());
                let name = core::str::from_utf8(&a2.data[..nul]).ok()?;
                if name.is_empty() {
                    Some(PrtRoute::Direct(index))
                } else {
                    Some(PrtRoute::Link {
                        source: String::from(name),
                        index,
                    })
                }
            }
            _ => None,
        };
    }
    None
}

/// Convenience wrapper for direct-GSI `_PRT` lookups.
#[cfg(test)]
pub fn lookup_gsi(output: &[u8], device_slot: u8, pci_pin: u8) -> Option<u32> {
    match lookup_route(output, device_slot, pci_pin)? {
        PrtRoute::Direct(gsi) => Some(gsi),
        PrtRoute::Link { .. } => None,
    }
}

/// Parse an ACPI `_CRS` `ACPI_EVAL_OUTPUT_BUFFER` (returned by evaluating
/// `<link>._CRS` on a PCI Interrupt Link Device) and extract the interrupt at
/// `source_index`.
pub fn parse_crs_irq(output: &[u8], source_index: u32) -> Option<PrtIrq> {
    let total_len = output_required_length(output)?;
    let bytes = output.get(..total_len.min(output.len()))?;
    let count = u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?) as usize;
    if count == 0 {
        return None;
    }
    let arg = next_arg(bytes, 12)?;
    if arg.kind != ACPI_METHOD_ARGUMENT_BUFFER {
        return None;
    }
    parse_resource_template_irq(arg.data, source_index)
}

/// Scan an ACPI Resource Template byte stream (`_CRS` buffer) for an Extended
/// Interrupt Descriptor (`0x89`) or Small IRQ Descriptor (`0x22`/`0x23`).
pub fn parse_resource_template_irq(buf: &[u8], source_index: u32) -> Option<PrtIrq> {
    let mut at = 0usize;
    while at < buf.len() {
        let tag = buf[at];
        if tag & 0x80 == 0 {
            // Small resource item: bits [7:3] = name, bits [2:0] = payload length.
            let name = tag >> 3;
            let len = usize::from(tag & 0x07);
            let next = at.checked_add(1 + len)?;
            if next > buf.len() {
                return None;
            }
            if name == 0x0F {
                // End Tag (0x78 / 0x79).
                break;
            }
            if name == 0x04 && (len == 2 || len == 3) {
                // Small IRQ Descriptor (0x22 or 0x23).
                let mask = u16::from_le_bytes([buf[at + 1], buf[at + 2]]);
                let mut seen = 0u32;
                for irq in 0u32..16 {
                    if mask & (1u16 << irq) != 0 {
                        if seen == source_index {
                            let (edge, active_low) = if len == 3 {
                                let flags = buf[at + 3];
                                (flags & 0x01 != 0, flags & 0x08 != 0)
                            } else {
                                (true, false)
                            };
                            return Some(PrtIrq {
                                gsi: irq,
                                edge,
                                active_low,
                            });
                        }
                        seen += 1;
                    }
                }
            }
            at = next;
        } else {
            // Large resource item: 1-byte tag + 2-byte LE length + payload.
            let len_bytes = buf.get(at + 1..at + 3)?;
            let len = usize::from(u16::from_le_bytes([len_bytes[0], len_bytes[1]]));
            let next = at.checked_add(3 + len)?;
            if next > buf.len() {
                return None;
            }
            if tag == 0x89 && len >= 2 {
                // Extended Interrupt Descriptor (ACPI 6.x §6.4.3.6):
                // +3: flags (bit 1: 1=edge/0=level, bit 2: 1=active-low/0=active-high)
                // +4: interrupt table length
                // +5..: u32 LE interrupt numbers
                let flags = buf[at + 3];
                let count = usize::from(buf[at + 4]);
                let idx = source_index as usize;
                if idx < count {
                    let off = at + 5 + idx * 4;
                    if off + 4 <= next {
                        let gsi = u32::from_le_bytes(buf[off..off + 4].try_into().ok()?);
                        return Some(PrtIrq {
                            gsi,
                            edge: flags & 0x02 != 0,
                            active_low: flags & 0x04 != 0,
                        });
                    }
                }
            }
            at = next;
        }
    }
    None
}

/// Replace any non-message line interrupt in `boot` with an ACPI `_PRT`-routed
/// GSI (or append one if `boot` had none), so resource assignment uses the
/// APIC GSI instead of firmware's stale PIC `InterruptLine`.
pub fn apply_routed_gsi(boot: &mut Vec<Partial>, gsi: u32) {
    let routed = Partial::interrupt(SHARE_SHARED, 0, gsi as u16, 0, gsi, u64::MAX);
    let mut replaced = false;
    for partial in boot.iter_mut() {
        if partial.kind == TYPE_INTERRUPT && !partial.is_message() {
            *partial = routed.clone();
            replaced = true;
        }
    }
    if !replaced {
        boot.push(routed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lib::pnp::assign::{self, Claims};
    use crate::lib::pnp::resources::{IoDescriptor, IoList, TYPE_MEMORY};

    fn push_arg(buf: &mut Vec<u8>, kind: u16, data: &[u8]) {
        buf.extend_from_slice(&kind.to_le_bytes());
        buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
        buf.extend_from_slice(data);
        if data.len() < 4 {
            buf.resize(buf.len() + (4 - data.len()), 0);
        }
    }

    fn push_int(buf: &mut Vec<u8>, val: u32) {
        push_arg(buf, ACPI_METHOD_ARGUMENT_INTEGER, &val.to_le_bytes());
    }

    fn build_prt(entries: &[(u64, u32, Option<&str>, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // Length patched below
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for &(addr, pin, source, gsi) in entries {
            let mut pkg = Vec::new();
            if addr > u64::from(u32::MAX) {
                push_arg(&mut pkg, ACPI_METHOD_ARGUMENT_INTEGER, &addr.to_le_bytes());
            } else {
                push_int(&mut pkg, addr as u32);
            }
            push_int(&mut pkg, pin);
            match source {
                None => push_int(&mut pkg, 0),
                Some(s) => {
                    let mut bytes = s.as_bytes().to_vec();
                    bytes.push(0);
                    push_arg(&mut pkg, ACPI_METHOD_ARGUMENT_STRING, &bytes);
                }
            }
            push_int(&mut pkg, gsi);
            push_arg(&mut out, ACPI_METHOD_ARGUMENT_PACKAGE, &pkg);
        }
        let len = out.len() as u32;
        out[4..8].copy_from_slice(&len.to_le_bytes());
        out
    }

    fn build_crs_output(template: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        push_arg(&mut out, ACPI_METHOD_ARGUMENT_BUFFER, template);
        let len = out.len() as u32;
        out[4..8].copy_from_slice(&len.to_le_bytes());
        out
    }

    #[test]
    fn direct_gsi_prt_resolves_slot3_inta_to_gsi23() {
        let prt = build_prt(&[
            (0x0001_FFFF, 0, None, 16),
            (0x0002_FFFF, 0, Some(""), 22),
            (0x0003_FFFF, 0, None, 23),
            (0x0003_FFFF, 1, None, 16),
        ]);
        assert_eq!(output_required_length(&prt), Some(prt.len()));
        assert_eq!(lookup_gsi(&prt, 3, 1), Some(23));
        assert_eq!(lookup_gsi(&prt, 3, 2), Some(16));
        assert_eq!(lookup_gsi(&prt, 2, 1), Some(22));
        assert_eq!(lookup_gsi(&prt, 3, 3), None);
        assert_eq!(lookup_gsi(&prt, 3, 0), None);
        assert_eq!(lookup_gsi(&prt, 3, 5), None);
    }

    #[test]
    fn q35_link_device_prt_and_crs_resolve_slot3_inta_to_gsi23() {
        // Reproduces QEMU Q35 PCI0._PRT in APIC mode: slot 3 INTA# -> link device
        // "GSIH" (SourceIndex 0), whose `_CRS` Extended Interrupt Descriptor holds
        // GSI 23, level-triggered, active-low.
        let prt = build_prt(&[
            (0x0003_FFFF, 0, Some("GSIH"), 0),
            (0x0004_FFFF, 0, None, 20),
        ]);
        assert_eq!(
            lookup_route(&prt, 3, 1),
            Some(PrtRoute::Link {
                source: String::from("GSIH"),
                index: 0,
            })
        );
        assert_eq!(lookup_gsi(&prt, 3, 1), None);
        assert_eq!(lookup_gsi(&prt, 4, 1), Some(20));

        // Extended Interrupt Descriptor: tag=0x89, len=6, flags=0x0D (consumer|level|low|shared),
        // count=1, gsi=23, followed by End Tag (0x79, 0x00).
        let crs = build_crs_output(&[0x89, 0x06, 0x00, 0x0D, 0x01, 23, 0, 0, 0, 0x79, 0x00]);
        assert_eq!(
            parse_crs_irq(&crs, 0),
            Some(PrtIrq {
                gsi: 23,
                edge: false,
                active_low: true,
            })
        );
        assert_eq!(parse_crs_irq(&crs, 1), None);
    }

    #[test]
    fn crs_small_irq_descriptor_is_parsed() {
        // Small IRQ Descriptor with flags: tag=0x23 (len 3), mask=0x0800 (IRQ 11),
        // flags=0x18 (active-low, level, shared), followed by End Tag.
        let crs = build_crs_output(&[0x23, 0x00, 0x08, 0x18, 0x79, 0x00]);
        assert_eq!(
            parse_crs_irq(&crs, 0),
            Some(PrtIrq {
                gsi: 11,
                edge: false,
                active_low: true,
            })
        );
    }

    #[test]
    fn malformed_and_truncated_buffers_do_not_panic() {
        assert_eq!(lookup_route(&[], 3, 1), None);
        assert_eq!(lookup_route(&[0u8; 16], 3, 1), None);
        let prt = build_prt(&[(0x0003_FFFF, 0, None, 23)]);
        for len in 0..prt.len() {
            assert_eq!(lookup_route(&prt[..len], 3, 1), None);
        }
        let crs = build_crs_output(&[0x89, 0x06, 0x00, 0x0D, 0x01, 23, 0, 0, 0, 0x79, 0x00]);
        for len in 0..crs.len() {
            let _ = parse_crs_irq(&crs[..len], 0);
        }
    }

    #[test]
    fn pci_bridge_pin_swizzling_matches_spec() {
        assert_eq!(swizzle_pin(0, 0), None);
        assert_eq!(swizzle_pin(5, 0), None);
        assert_eq!(swizzle_pin(1, 0), Some(1));
        assert_eq!(swizzle_pin(1, 1), Some(2));
        assert_eq!(swizzle_pin(1, 3), Some(4));
        assert_eq!(swizzle_pin(4, 1), Some(1));
    }

    #[test]
    fn routed_gsi_replaces_stale_boot_irq_in_assignment() {
        let mut boot = alloc::vec![
            Partial::range(TYPE_MEMORY, 1, 0, 0xFEBC_0000, 0x20000),
            Partial::interrupt(SHARE_SHARED, 0, 11, 0, 11, u64::MAX),
        ];
        apply_routed_gsi(&mut boot, 23);

        let wanted = IoList {
            version: 1,
            revision: 1,
            descriptors: alloc::vec![IoDescriptor::interrupt(0, SHARE_SHARED, 0, 0, 0xFFFF_FFFF,)],
        };
        let assigned = assign::assign(&wanted, &boot, &Claims::new(), &|_| false).unwrap();
        assert_eq!(
            assigned.partials[0].as_interrupt(),
            Some((23, 0, 23, 0xFFFF_FFFF))
        );
        assert_eq!(assigned.ranges[0].start, 23);
    }

    #[test]
    fn eval_input_and_ex_have_expected_signatures() {
        assert_eq!(&eval_input(*b"_PRT"), b"AeiB_PRT");
        let ex = eval_input_ex("GSIH._CRS").unwrap();
        assert_eq!(&ex[..4], b"AeiA");
        assert_eq!(&ex[4..14], b"GSIH._CRS\0");
        assert_eq!(eval_input_ex(""), None);
    }

    #[test]
    fn prt_handles_64bit_addr_non_package_entries_and_invalid_sources() {
        // 64-bit integer address (> u32::MAX) still masks slot bits [20:16].
        let prt64 = build_prt(&[(0x0000_0001_0003_FFFF, 0, None, 21)]);
        assert_eq!(lookup_gsi(&prt64, 3, 1), Some(21));

        // Non-package top-level entry is skipped before the matching package.
        let mut out = Vec::new();
        out.extend_from_slice(&ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        push_int(&mut out, 0xDEAD_BEEF);
        let mut pkg = Vec::new();
        push_int(&mut pkg, 0x0005_FFFF);
        push_int(&mut pkg, 0);
        push_int(&mut pkg, 0);
        push_int(&mut pkg, 19);
        push_arg(&mut out, ACPI_METHOD_ARGUMENT_PACKAGE, &pkg);
        let len = out.len() as u32;
        out[4..8].copy_from_slice(&len.to_le_bytes());
        assert_eq!(lookup_gsi(&out, 5, 1), Some(19));

        // Invalid Source (non-zero integer) returns None.
        let mut bad_src = Vec::new();
        bad_src.extend_from_slice(&ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE.to_le_bytes());
        bad_src.extend_from_slice(&0u32.to_le_bytes());
        bad_src.extend_from_slice(&1u32.to_le_bytes());
        let mut pkg = Vec::new();
        push_int(&mut pkg, 0x0003_FFFF);
        push_int(&mut pkg, 0);
        push_int(&mut pkg, 7); // non-zero integer Source is invalid
        push_int(&mut pkg, 23);
        push_arg(&mut bad_src, ACPI_METHOD_ARGUMENT_PACKAGE, &pkg);
        let len = bad_src.len() as u32;
        bad_src[4..8].copy_from_slice(&len.to_le_bytes());
        assert_eq!(lookup_route(&bad_src, 3, 1), None);

        // Non-integer or wrong-size integer address fails arg_u64 cleanly.
        for (kind, data) in [
            (ACPI_METHOD_ARGUMENT_STRING, b"bad\0".as_slice()),
            (ACPI_METHOD_ARGUMENT_INTEGER, &[1u8, 2u8]),
        ] {
            let mut bad_addr = Vec::new();
            bad_addr.extend_from_slice(&ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE.to_le_bytes());
            bad_addr.extend_from_slice(&0u32.to_le_bytes());
            bad_addr.extend_from_slice(&1u32.to_le_bytes());
            let mut pkg = Vec::new();
            push_arg(&mut pkg, kind, data);
            push_int(&mut pkg, 0);
            push_int(&mut pkg, 0);
            push_int(&mut pkg, 16);
            push_arg(&mut bad_addr, ACPI_METHOD_ARGUMENT_PACKAGE, &pkg);
            let len = bad_addr.len() as u32;
            bad_addr[4..8].copy_from_slice(&len.to_le_bytes());
            assert_eq!(lookup_route(&bad_addr, 0, 1), None);
        }
    }

    #[test]
    fn crs_parsing_edge_cases_and_append_routed_gsi() {
        // count == 0 and non-buffer argument both return None.
        let mut zero_count = Vec::new();
        zero_count.extend_from_slice(&ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE.to_le_bytes());
        zero_count.extend_from_slice(&12u32.to_le_bytes());
        zero_count.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_crs_irq(&zero_count, 0), None);

        let mut int_arg = Vec::new();
        int_arg.extend_from_slice(&ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE.to_le_bytes());
        int_arg.extend_from_slice(&20u32.to_le_bytes());
        int_arg.extend_from_slice(&1u32.to_le_bytes());
        push_int(&mut int_arg, 42);
        assert_eq!(parse_crs_irq(&int_arg, 0), None);

        // 2-byte Small IRQ Descriptor (0x22, no flags byte -> edge=true, active_low=false)
        // with two bits set (IRQ 5 and IRQ 10), followed by a non-0x89 large descriptor
        // (0x86, len=2) and a truncated 0x89 descriptor (count=2, only 1 GSI), then End Tag.
        let tmpl = [
            0x22, 0x20, 0x04, // Small IRQ mask = (1<<5)|(1<<10)
            0x86, 0x02, 0x00, 0xAA, 0xBB, // Non-0x89 large descriptor, skipped
            0x89, 0x06, 0x00, 0x0F, 0x02, 24, 0, 0, 0, // count=2, only 1 u32 present
            0x79, 0x00, // End Tag
        ];
        assert_eq!(
            parse_resource_template_irq(&tmpl, 0),
            Some(PrtIrq {
                gsi: 5,
                edge: true,
                active_low: false,
            })
        );
        assert_eq!(
            parse_resource_template_irq(&tmpl, 1),
            Some(PrtIrq {
                gsi: 10,
                edge: true,
                active_low: false,
            })
        );
        // source_index=2 misses the 2-bit small IRQ and hits the truncated 0x89.
        assert_eq!(parse_resource_template_irq(&tmpl, 2), None);

        // Truncated small item and truncated large item return None.
        assert_eq!(parse_resource_template_irq(&[0x22, 0x01], 0), None);
        assert_eq!(
            parse_resource_template_irq(&[0x89, 0x06, 0x00, 0x0D], 0),
            None
        );

        // apply_routed_gsi appends when boot has no existing line interrupt.
        let mut boot = alloc::vec![Partial::range(TYPE_MEMORY, 1, 0, 0xFEBC_0000, 0x20000)];
        apply_routed_gsi(&mut boot, 23);
        assert_eq!(boot.len(), 2);
        assert_eq!(boot[1].as_interrupt(), Some((23, 0, 23, u64::MAX)));
    }
}
