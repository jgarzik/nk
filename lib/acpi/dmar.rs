//! Intel VT-d ACPI `DMAR` (DMA Remapping Reporting) table parser.
//!
//! Reference: Intel Virtualization Technology for Directed I/O Architecture
//! Specification, Chapter 8 ("BIOS Considerations" / Remapping Reporting
//! Structure). Untrusted firmware input: every offset, length, and arithmetic
//! operation is checked without panicking.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

use crate::lib::acpi::{u16_at, u32_at, u64_at};

/// Fixed `DMAR` table header length (36-byte SDT header + HAW + Flags + 10 reserved).
pub const DMAR_HEADER: usize = 48;

/// Remapping structure type: DMA Remapping Hardware Unit Definition.
pub const TYPE_DRHD: u16 = 0;
/// Remapping structure type: Reserved Memory Region Reporting.
pub const TYPE_RMRR: u16 = 1;
/// Remapping structure type: Root Port ATS Capability Reporting.
pub const TYPE_ATSR: u16 = 2;

/// `DRHD.Flags`: unit covers all PCI devices under its segment not explicitly
/// claimed by another DRHD on the same segment.
pub const DRHD_INCLUDE_PCI_ALL: u8 = 1 << 0;

/// `DMAR.Flags`: platform supports interrupt remapping.
pub const DMAR_FLAG_INTR_REMAP: u8 = 1 << 0;
/// `DMAR.Flags`: firmware requests x2APIC opt-out.
pub const DMAR_FLAG_X2APIC_OPT_OUT: u8 = 1 << 1;

/// Device scope type inside DRHD/RMRR/ATSR structures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceScopeKind {
    PciEndpoint,
    PciSubHierarchy,
    IoApic,
    MsiCapableHpet,
    AcpiNamespace,
    Unknown(u8),
}

impl DeviceScopeKind {
    fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::PciEndpoint,
            2 => Self::PciSubHierarchy,
            3 => Self::IoApic,
            4 => Self::MsiCapableHpet,
            5 => Self::AcpiNamespace,
            other => Self::Unknown(other),
        }
    }
}

/// One Device Scope entry inside a DRHD or RMRR structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceScope<'a> {
    pub kind: DeviceScopeKind,
    pub enumeration_id: u8,
    pub start_bus: u8,
    path_bytes: &'a [u8],
}

impl<'a> DeviceScope<'a> {
    /// Iterator of `(device, function)` hops along the PCI path starting from
    /// `start_bus`.
    pub fn path(&self) -> impl Iterator<Item = (u8, u8)> + 'a {
        self.path_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[dev, func]| (dev, func))
    }

    /// True if this scope directly names single-hop PCI device `(bus, dev, func)`.
    pub fn matches_direct_bdf(&self, bus: u8, dev: u8, func: u8) -> bool {
        if self.start_bus != bus {
            return false;
        }
        if self.path_bytes.len() == 2 {
            let Some(&d) = self.path_bytes.first() else {
                return false;
            };
            let Some(&f) = self.path_bytes.get(1) else {
                return false;
            };
            d == dev && f == func
        } else {
            false
        }
    }
}

/// Iterator over Device Scope entries within a slice.
#[derive(Clone, Copy)]
pub struct DeviceScopes<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for DeviceScopes<'a> {
    type Item = DeviceScope<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let kind = DeviceScopeKind::from_raw(*self.rest.first()?);
        let len = usize::from(*self.rest.get(1)?);
        let enumeration_id = *self.rest.get(4)?;
        let start_bus = *self.rest.get(5)?;
        let path_bytes = self.rest.get(6..len)?;
        self.rest = self.rest.get(len..)?;
        Some(DeviceScope {
            kind,
            enumeration_id,
            start_bus,
            path_bytes,
        })
    }
}

fn validate_scopes(mut rest: &[u8]) -> bool {
    while !rest.is_empty() {
        let Some(&len_b) = rest.get(1) else {
            return false;
        };
        let len = usize::from(len_b);
        if len < 6 || len > rest.len() {
            return false;
        }
        // Path bytes after the 6-byte header must be `(dev, func)` pairs.
        let Some(path_len) = len.checked_sub(6) else {
            return false;
        };
        if path_len % 2 != 0 {
            return false;
        }
        let Some(next) = rest.get(len..) else {
            return false;
        };
        rest = next;
    }
    true
}

/// One DMA Remapping Hardware Unit Definition (DRHD).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drhd<'a> {
    pub flags: u8,
    pub segment: u16,
    pub register_base: u64,
    scopes: &'a [u8],
}

impl<'a> Drhd<'a> {
    /// True if `INCLUDE_PCI_ALL` is set on this DRHD.
    pub fn include_pci_all(&self) -> bool {
        (self.flags & DRHD_INCLUDE_PCI_ALL) != 0
    }

    /// Device scopes explicitly listed for this DRHD.
    pub fn scopes(&self) -> DeviceScopes<'a> {
        DeviceScopes { rest: self.scopes }
    }
}

/// One Reserved Memory Region Reporting (RMRR) structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rmrr<'a> {
    pub segment: u16,
    /// Inclusive physical base address of the reserved region.
    pub base: u64,
    /// Inclusive physical limit address of the reserved region (`limit >= base`).
    pub limit: u64,
    scopes: &'a [u8],
}

impl<'a> Rmrr<'a> {
    /// Device scopes to which this RMRR applies.
    pub fn scopes(&self) -> DeviceScopes<'a> {
        DeviceScopes { rest: self.scopes }
    }

    /// True if this RMRR applies to PCI device `(segment, bus, dev, func)`.
    pub fn applies_to_bdf(&self, segment: u16, bus: u8, dev: u8, func: u8) -> bool {
        if self.segment != segment {
            return false;
        }
        self.scopes().any(|s| {
            matches!(
                s.kind,
                DeviceScopeKind::PciEndpoint | DeviceScopeKind::PciSubHierarchy
            ) && s.matches_direct_bdf(bus, dev, func)
        })
    }
}

/// Validated ACPI `DMAR` table.
#[derive(Debug, Clone, Copy)]
pub struct Dmar<'a> {
    haw: u8,
    flags: u8,
    entries: &'a [u8],
}

/// Parse and strictly validate an ACPI `DMAR` table. Returns `None` if the
/// header or any remapping structure / device scope is malformed.
pub fn parse_dmar(table: &[u8]) -> Option<Dmar<'_>> {
    if table.len() < DMAR_HEADER || table.get(0..4)? != b"DMAR" {
        return None;
    }
    let declared_len = usize::try_from(u32_at(table, 4)?).ok()?;
    if declared_len < DMAR_HEADER || declared_len > table.len() {
        return None;
    }
    let haw = *table.get(36)?;
    let flags = *table.get(37)?;
    let entries = table.get(DMAR_HEADER..declared_len)?;

    // Validate every remapping structure upfront so iteration is infallible.
    let mut rest = entries;
    while !rest.is_empty() {
        let kind = u16_at(rest, 0)?;
        let len = usize::from(u16_at(rest, 2)?);
        if len < 4 || len > rest.len() {
            return None;
        }
        let entry = rest.get(..len)?;
        match kind {
            TYPE_DRHD => {
                if len < 16 {
                    return None;
                }
                let reg_base = u64_at(entry, 8)?;
                if reg_base == 0 || (reg_base & 0xFFF) != 0 {
                    return None;
                }
                if !validate_scopes(entry.get(16..)?) {
                    return None;
                }
            }
            TYPE_RMRR => {
                if len < 24 {
                    return None;
                }
                let base = u64_at(entry, 8)?;
                let limit = u64_at(entry, 16)?;
                if limit < base {
                    return None;
                }
                if !validate_scopes(entry.get(24..)?) {
                    return None;
                }
            }
            TYPE_ATSR if len < 8 || !validate_scopes(entry.get(8..)?) => {
                return None;
            }
            _ => {}
        }
        rest = rest.get(len..)?;
    }

    Some(Dmar {
        haw,
        flags,
        entries,
    })
}

impl<'a> Dmar<'a> {
    /// Maximum DMA physical address width in bits (`HostAddressWidth + 1`).
    pub fn host_address_width_bits(&self) -> u8 {
        self.haw.saturating_add(1)
    }

    /// True if interrupt remapping is advertised by firmware.
    pub fn interrupt_remapping_supported(&self) -> bool {
        (self.flags & DMAR_FLAG_INTR_REMAP) != 0
    }

    /// Iterator over every `DRHD` unit in the table.
    pub fn drhds(&self) -> impl Iterator<Item = Drhd<'a>> + 'a {
        DmarRawIter { rest: self.entries }.filter_map(|(kind, entry)| {
            if kind != TYPE_DRHD {
                return None;
            }
            Some(Drhd {
                flags: *entry.get(4)?,
                segment: u16_at(entry, 6)?,
                register_base: u64_at(entry, 8)?,
                scopes: entry.get(16..)?,
            })
        })
    }

    /// Iterator over every `RMRR` reserved memory region in the table.
    pub fn rmrrs(&self) -> impl Iterator<Item = Rmrr<'a>> + 'a {
        DmarRawIter { rest: self.entries }.filter_map(|(kind, entry)| {
            if kind != TYPE_RMRR {
                return None;
            }
            Some(Rmrr {
                segment: u16_at(entry, 6)?,
                base: u64_at(entry, 8)?,
                limit: u64_at(entry, 16)?,
                scopes: entry.get(24..)?,
            })
        })
    }

    /// Find the `DRHD` unit governing PCI device `(segment, bus, dev, func)`:
    /// explicit endpoint/sub-hierarchy scopes take precedence over an
    /// `INCLUDE_PCI_ALL` unit on the same segment.
    pub fn drhd_for_bdf(&self, segment: u16, bus: u8, dev: u8, func: u8) -> Option<Drhd<'a>> {
        let mut fallback: Option<Drhd<'a>> = None;
        for drhd in self.drhds() {
            if drhd.segment != segment {
                continue;
            }
            if drhd.scopes().any(|s| {
                matches!(
                    s.kind,
                    DeviceScopeKind::PciEndpoint | DeviceScopeKind::PciSubHierarchy
                ) && s.matches_direct_bdf(bus, dev, func)
            }) {
                return Some(drhd);
            }
            if drhd.include_pci_all() && fallback.is_none() {
                fallback = Some(drhd);
            }
        }
        fallback
    }
}

struct DmarRawIter<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for DmarRawIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let kind = u16_at(self.rest, 0)?;
        let len = usize::from(u16_at(self.rest, 2)?);
        let entry = self.rest.get(..len)?;
        self.rest = self.rest.get(len..)?;
        Some((kind, entry))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dmar(haw: u8, flags: u8, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![0u8; 12];
        body[0] = haw;
        body[1] = flags;
        for e in entries {
            body.extend_from_slice(e);
        }
        let len = (36 + body.len()) as u32;
        let mut t = vec![0u8; 36];
        t[0..4].copy_from_slice(b"DMAR");
        t[4..8].copy_from_slice(&len.to_le_bytes());
        t.extend_from_slice(&body);
        let sum = t.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        t[9] = 0u8.wrapping_sub(sum);
        t
    }

    fn drhd_entry(flags: u8, seg: u16, base: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
        let mut e = vec![0u8; 16];
        e[0..2].copy_from_slice(&TYPE_DRHD.to_le_bytes());
        e[4] = flags;
        e[6..8].copy_from_slice(&seg.to_le_bytes());
        e[8..16].copy_from_slice(&base.to_le_bytes());
        for s in scopes {
            e.extend_from_slice(s);
        }
        let len = e.len() as u16;
        e[2..4].copy_from_slice(&len.to_le_bytes());
        e
    }

    fn rmrr_entry(seg: u16, base: u64, limit: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
        let mut e = vec![0u8; 24];
        e[0..2].copy_from_slice(&TYPE_RMRR.to_le_bytes());
        e[6..8].copy_from_slice(&seg.to_le_bytes());
        e[8..16].copy_from_slice(&base.to_le_bytes());
        e[16..24].copy_from_slice(&limit.to_le_bytes());
        for s in scopes {
            e.extend_from_slice(s);
        }
        let len = e.len() as u16;
        e[2..4].copy_from_slice(&len.to_le_bytes());
        e
    }

    fn scope(kind: u8, enum_id: u8, start_bus: u8, path: &[(u8, u8)]) -> Vec<u8> {
        let mut s = vec![kind, (6 + path.len() * 2) as u8, 0, 0, enum_id, start_bus];
        for &(d, f) in path {
            s.push(d);
            s.push(f);
        }
        s
    }

    #[test]
    fn parses_drhd_rmrr_and_precedence() {
        let d0 = drhd_entry(0, 0, 0xFED9_0000, &[scope(1, 0, 0, &[(2, 0)])]);
        let d1 = drhd_entry(DRHD_INCLUDE_PCI_ALL, 0, 0xFED9_1000, &[]);
        let r0 = rmrr_entry(0, 0x000E_0000, 0x000E_FFFF, &[scope(1, 0, 0, &[(0x1F, 2)])]);
        let raw = build_dmar(38, DMAR_FLAG_INTR_REMAP, &[d0, d1, r0]);
        let dmar = parse_dmar(&raw).expect("valid DMAR");
        assert_eq!(dmar.host_address_width_bits(), 39);
        assert!(dmar.interrupt_remapping_supported());
        assert_eq!(dmar.drhds().count(), 2);
        assert_eq!(dmar.rmrrs().count(), 1);
        assert_eq!(
            dmar.drhd_for_bdf(0, 0, 2, 0).map(|d| d.register_base),
            Some(0xFED9_0000)
        );
        assert_eq!(
            dmar.drhd_for_bdf(0, 0, 0x1F, 2).map(|d| d.register_base),
            Some(0xFED9_1000)
        );
        assert_eq!(dmar.drhd_for_bdf(1, 0, 0, 0), None);
        let rmrr = dmar.rmrrs().next().unwrap();
        assert!(rmrr.applies_to_bdf(0, 0, 0x1F, 2));
        assert!(!rmrr.applies_to_bdf(0, 0, 2, 0));
        assert!(!rmrr.applies_to_bdf(1, 0, 0x1F, 2));
    }

    #[test]
    fn parses_all_scope_kinds_paths_and_atsr_validation() {
        let scopes = [
            scope(1, 0, 0, &[(1, 0)]),
            scope(2, 1, 0, &[(2, 0), (3, 1)]),
            scope(3, 2, 0, &[(0x1F, 0)]),
            scope(4, 3, 0, &[(0x1E, 0)]),
            scope(5, 4, 0, &[]),
            scope(9, 5, 0, &[(4, 0)]),
        ];
        let d0 = drhd_entry(0, 0, 0xFED9_0000, &scopes);
        // Valid ATSR entry (8-byte header + one scope).
        let mut atsr = vec![0u8; 8];
        atsr[0..2].copy_from_slice(&TYPE_ATSR.to_le_bytes());
        atsr.extend_from_slice(&scope(2, 0, 0, &[(0x1C, 0)]));
        let atsr_len = atsr.len() as u16;
        atsr[2..4].copy_from_slice(&atsr_len.to_le_bytes());
        let raw = build_dmar(38, 0, &[d0, atsr]);
        let dmar = parse_dmar(&raw).expect("valid DMAR with ATSR and all scope kinds");
        let drhd = dmar.drhds().next().unwrap();
        let parsed: Vec<_> = drhd.scopes().collect();
        assert_eq!(parsed.len(), 6);
        assert_eq!(parsed[0].kind, DeviceScopeKind::PciEndpoint);
        assert_eq!(parsed[1].kind, DeviceScopeKind::PciSubHierarchy);
        assert_eq!(parsed[1].path().collect::<Vec<_>>(), vec![(2, 0), (3, 1)]);
        // Multi-hop scope and bus mismatch do not match direct BDF.
        assert!(!parsed[1].matches_direct_bdf(0, 2, 0));
        assert!(!parsed[0].matches_direct_bdf(1, 1, 0));
        assert_eq!(parsed[2].kind, DeviceScopeKind::IoApic);
        assert_eq!(parsed[3].kind, DeviceScopeKind::MsiCapableHpet);
        assert_eq!(parsed[4].kind, DeviceScopeKind::AcpiNamespace);
        assert_eq!(parsed[5].kind, DeviceScopeKind::Unknown(9));

        // Reject short DRHD (< 16), short RMRR (< 24), short ATSR (< 8), and short scope (< 6).
        let short_drhd = vec![0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_dmar(&build_dmar(38, 0, &[short_drhd])).is_none());
        let short_rmrr = vec![1, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_dmar(&build_dmar(38, 0, &[short_rmrr])).is_none());
        let short_atsr = vec![2, 0, 6, 0, 0, 0];
        assert!(parse_dmar(&build_dmar(38, 0, &[short_atsr])).is_none());
        let short_scope = vec![1, 4, 0, 0];
        assert!(
            parse_dmar(&build_dmar(
                38,
                0,
                &[drhd_entry(0, 0, 0xFED9_0000, &[short_scope])]
            ))
            .is_none()
        );
    }

    #[test]
    fn rejects_malformed_dmar_and_survives_corruption_sweep() {
        let base = build_dmar(
            38,
            0,
            &[
                drhd_entry(
                    DRHD_INCLUDE_PCI_ALL,
                    0,
                    0xFED9_0000,
                    &[scope(1, 0, 0, &[(1, 0)])],
                ),
                rmrr_entry(0, 0x1000, 0x2FFF, &[scope(1, 0, 0, &[(2, 0)])]),
            ],
        );
        // Truncations never panic and fail cleanly.
        for cut in 0..base.len() {
            assert!(parse_dmar(&base[..cut]).is_none());
        }
        // Unaligned DRHD base rejected.
        let bad_align = build_dmar(38, 0, &[drhd_entry(1, 0, 0xFED9_0001, &[])]);
        assert!(parse_dmar(&bad_align).is_none());
        // Inverted RMRR rejected.
        let bad_rmrr = build_dmar(38, 0, &[rmrr_entry(0, 0x3000, 0x1000, &[])]);
        assert!(parse_dmar(&bad_rmrr).is_none());
        // Odd scope length rejected.
        let mut odd_scope = scope(1, 0, 0, &[(1, 0)]);
        odd_scope[1] = 7;
        odd_scope.pop();
        let bad_scope = build_dmar(38, 0, &[drhd_entry(1, 0, 0xFED9_0000, &[odd_scope])]);
        assert!(parse_dmar(&bad_scope).is_none());
        // Deterministic single-byte corruption sweep never panics.
        for i in 0..base.len() {
            for delta in [0x01u8, 0x80, 0xFF] {
                let mut mutated = base.clone();
                mutated[i] ^= delta;
                if let Some(parsed) = parse_dmar(&mutated) {
                    let _ = parsed.drhds().count();
                    let _ = parsed.rmrrs().count();
                    let _ = parsed.drhd_for_bdf(0, 0, 1, 0);
                }
            }
        }
    }
}
