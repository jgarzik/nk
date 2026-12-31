//! ARM ACPI `IORT` (IO Remapping Table) parser for SMMUv3 and PCI Root Complex
//! StreamID routing.
//!
//! Reference: ARM Document Number DEN 0049D ("IO Remapping Table Platform Design
//! Document"). Untrusted firmware input: every offset, length, and arithmetic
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

/// Fixed `IORT` table header length (36-byte SDT header + count + offset + 4 reserved).
pub const IORT_HEADER: usize = 48;

/// IORT node types (DEN 0049D).
pub const NODE_ITS_GROUP: u8 = 0;
pub const NODE_NAMED_COMPONENT: u8 = 1;
pub const NODE_PCI_ROOT_COMPLEX: u8 = 2;
pub const NODE_SMMU_V1_V2: u8 = 3;
pub const NODE_SMMU_V3: u8 = 4;
pub const NODE_PMCG: u8 = 5;
pub const NODE_RMR: u8 = 6;

/// `IORT` ID mapping flag: single mapping (`output_base` applies to all inputs).
pub const ID_MAPPING_SINGLE: u32 = 1 << 0;

/// Minimum IORT node header length (common header across all node types).
const NODE_HEADER_LEN: usize = 16;
/// Length of one IORT ID mapping entry.
const ID_MAPPING_LEN: usize = 20;
/// Minimum length of a PCI Root Complex node (DEN 0049D Table 13).
const PCI_RC_MIN_LEN: usize = 36;
/// Minimum length of an SMMUv3 node (DEN 0049D Table 15).
const SMMU_V3_MIN_LEN: usize = 52;

/// One ID mapping entry attached to an IORT node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdMapping {
    pub input_base: u32,
    /// Number of IDs minus 1 (per DEN 0049D, `0` maps 1 ID, `N` maps `N + 1` IDs).
    pub id_count: u32,
    pub output_base: u32,
    /// Byte offset from the start of the IORT table to the target node.
    pub output_reference: u32,
    pub flags: u32,
}

impl IdMapping {
    /// Translate `input_id` through this mapping if it falls within range.
    pub fn map(&self, input_id: u32) -> Option<(u32, usize)> {
        let target = usize::try_from(self.output_reference).ok()?;
        if (self.flags & ID_MAPPING_SINGLE) != 0 {
            return Some((self.output_base, target));
        }
        let delta = input_id.checked_sub(self.input_base)?;
        if delta <= self.id_count {
            Some((self.output_base.checked_add(delta)?, target))
        } else {
            None
        }
    }
}

/// One SMMUv3 IORT node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmmuV3Node {
    /// Byte offset of this node from the start of the IORT table.
    pub offset: usize,
    pub base_address: u64,
    pub flags: u32,
    pub model: u32,
    pub event_gsiv: u32,
    pub pri_gsiv: u32,
    pub gerr_gsiv: u32,
    pub sync_gsiv: u32,
}

/// One PCI Root Complex IORT node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciRootComplexNode<'a> {
    pub offset: usize,
    pub segment: u32,
    pub ats_attribute: u32,
    mappings: &'a [u8],
}

impl<'a> PciRootComplexNode<'a> {
    /// Iterator over every ID mapping on this PCI Root Complex node.
    pub fn id_mappings(&self) -> impl Iterator<Item = IdMapping> + 'a {
        self.mappings
            .as_chunks::<ID_MAPPING_LEN>()
            .0
            .iter()
            .filter_map(|chunk| {
                Some(IdMapping {
                    input_base: u32_at(chunk, 0)?,
                    id_count: u32_at(chunk, 4)?,
                    output_base: u32_at(chunk, 8)?,
                    output_reference: u32_at(chunk, 12)?,
                    flags: u32_at(chunk, 16)?,
                })
            })
    }
}

/// Validated ACPI `IORT` table.
#[derive(Debug, Clone, Copy)]
pub struct Iort<'a> {
    table: &'a [u8],
    node_count: u32,
    node_offset: usize,
}

/// Parse and strictly validate an ACPI `IORT` table. Returns `None` if the
/// header or any node / ID mapping array is out of bounds or malformed.
pub fn parse_iort(table: &[u8]) -> Option<Iort<'_>> {
    if table.len() < IORT_HEADER || table.get(0..4)? != b"IORT" {
        return None;
    }
    let declared_len = usize::try_from(u32_at(table, 4)?).ok()?;
    if declared_len < IORT_HEADER || declared_len > table.len() {
        return None;
    }
    let table = table.get(..declared_len)?;
    let node_count = u32_at(table, 36)?;
    let node_offset = usize::try_from(u32_at(table, 40)?).ok()?;
    if node_offset < IORT_HEADER || node_offset > table.len() {
        return None;
    }

    // Validate every node sequentially.
    let mut off = node_offset;
    for _ in 0..node_count {
        let node_slice = table.get(off..)?;
        if node_slice.len() < NODE_HEADER_LEN {
            return None;
        }
        let kind = *node_slice.first()?;
        let len = usize::from(u16_at(node_slice, 1)?);
        if len < NODE_HEADER_LEN || len > node_slice.len() {
            return None;
        }
        let node = node_slice.get(..len)?;
        let map_count = usize::try_from(u32_at(node, 8)?).ok()?;
        let map_off = usize::try_from(u32_at(node, 12)?).ok()?;
        if map_count > 0 {
            let map_bytes = map_count.checked_mul(ID_MAPPING_LEN)?;
            let map_end = map_off.checked_add(map_bytes)?;
            if map_off < NODE_HEADER_LEN || map_end > len {
                return None;
            }
        }
        match kind {
            NODE_PCI_ROOT_COMPLEX => {
                if len < PCI_RC_MIN_LEN {
                    return None;
                }
            }
            NODE_SMMU_V3 => {
                if len < SMMU_V3_MIN_LEN {
                    return None;
                }
                let base = u64_at(node, 16)?;
                if base == 0 || (base & 0xFFF) != 0 {
                    return None;
                }
            }
            _ => {}
        }
        off = off.checked_add(len)?;
    }

    Some(Iort {
        table,
        node_count,
        node_offset,
    })
}

impl<'a> Iort<'a> {
    fn raw_nodes(&self) -> IortNodeIter<'a> {
        IortNodeIter {
            table: self.table,
            remaining: self.node_count,
            offset: self.node_offset,
        }
    }

    /// Iterator over every SMMUv3 node in this IORT table.
    pub fn smmuv3_nodes(&self) -> impl Iterator<Item = SmmuV3Node> + 'a {
        self.raw_nodes().filter_map(|(offset, kind, node)| {
            if kind != NODE_SMMU_V3 {
                return None;
            }
            Some(SmmuV3Node {
                offset,
                base_address: u64_at(node, 16)?,
                flags: u32_at(node, 24)?,
                model: u32_at(node, 32)?,
                event_gsiv: u32_at(node, 36)?,
                pri_gsiv: u32_at(node, 40)?,
                gerr_gsiv: u32_at(node, 44)?,
                sync_gsiv: u32_at(node, 48)?,
            })
        })
    }

    /// Iterator over every PCI Root Complex node in this IORT table.
    pub fn pci_root_complexes(&self) -> impl Iterator<Item = PciRootComplexNode<'a>> + 'a {
        self.raw_nodes().filter_map(|(offset, kind, node)| {
            if kind != NODE_PCI_ROOT_COMPLEX {
                return None;
            }
            let map_count = usize::try_from(u32_at(node, 8)?).ok()?;
            let map_off = usize::try_from(u32_at(node, 12)?).ok()?;
            let mappings = if map_count == 0 {
                &[]
            } else {
                let map_bytes = map_count.checked_mul(ID_MAPPING_LEN)?;
                let map_end = map_off.checked_add(map_bytes)?;
                node.get(map_off..map_end)?
            };
            Some(PciRootComplexNode {
                offset,
                ats_attribute: u32_at(node, 24)?,
                segment: u32_at(node, 28)?,
                mappings,
            })
        })
    }

    /// Resolve a PCI `(segment, requester_id)` through the matching PCI Root
    /// Complex node's ID mappings to `(SmmuV3Node, stream_id)`.
    pub fn map_pci_requester(&self, segment: u32, requester_id: u16) -> Option<(SmmuV3Node, u32)> {
        let req = u32::from(requester_id);
        for rc in self.pci_root_complexes() {
            if rc.segment != segment {
                continue;
            }
            for mapping in rc.id_mappings() {
                if let Some((stream_id, target_off)) = mapping.map(req)
                    && let Some(smmu) = self.smmuv3_nodes().find(|s| s.offset == target_off)
                {
                    return Some((smmu, stream_id));
                }
            }
        }
        None
    }
}

struct IortNodeIter<'a> {
    table: &'a [u8],
    remaining: u32,
    offset: usize,
}

impl<'a> Iterator for IortNodeIter<'a> {
    type Item = (usize, u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let rest = self.table.get(self.offset..)?;
        let kind = *rest.first()?;
        let len = usize::from(u16_at(rest, 1)?);
        let node = rest.get(..len)?;
        let off = self.offset;
        self.offset = self.offset.checked_add(len)?;
        self.remaining = self.remaining.checked_sub(1)?;
        Some((off, kind, node))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_iort(nodes: &[Vec<u8>]) -> Vec<u8> {
        let mut t = vec![0u8; IORT_HEADER];
        t[0..4].copy_from_slice(b"IORT");
        t[36..40].copy_from_slice(&(nodes.len() as u32).to_le_bytes());
        t[40..44].copy_from_slice(&(IORT_HEADER as u32).to_le_bytes());
        for n in nodes {
            t.extend_from_slice(n);
        }
        let len = t.len() as u32;
        t[4..8].copy_from_slice(&len.to_le_bytes());
        let sum = t.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        t[9] = 0u8.wrapping_sub(sum);
        t
    }

    fn smmuv3_node(base: u64, event_gsiv: u32) -> Vec<u8> {
        let mut n = vec![0u8; 56];
        n[0] = NODE_SMMU_V3;
        let len = n.len() as u16;
        n[1..3].copy_from_slice(&len.to_le_bytes());
        n[16..24].copy_from_slice(&base.to_le_bytes());
        n[36..40].copy_from_slice(&event_gsiv.to_le_bytes());
        n
    }

    fn pci_rc_node(segment: u32, mappings: &[(u32, u32, u32, u32, u32)]) -> Vec<u8> {
        let map_off = PCI_RC_MIN_LEN;
        let mut n = vec![0u8; map_off];
        n[0] = NODE_PCI_ROOT_COMPLEX;
        n[8..12].copy_from_slice(&(mappings.len() as u32).to_le_bytes());
        n[12..16].copy_from_slice(&(map_off as u32).to_le_bytes());
        n[28..32].copy_from_slice(&segment.to_le_bytes());
        for &(in_base, count, out_base, out_ref, flags) in mappings {
            n.extend_from_slice(&in_base.to_le_bytes());
            n.extend_from_slice(&count.to_le_bytes());
            n.extend_from_slice(&out_base.to_le_bytes());
            n.extend_from_slice(&out_ref.to_le_bytes());
            n.extend_from_slice(&flags.to_le_bytes());
        }
        let len = n.len() as u16;
        n[1..3].copy_from_slice(&len.to_le_bytes());
        n
    }

    #[test]
    fn parses_smmuv3_and_maps_pci_requester_id() {
        let smmu_off = IORT_HEADER as u32;
        let smmu = smmuv3_node(0x0905_0000, 74);
        let rc = pci_rc_node(0, &[(0x0000, 0xFFFF, 0x0000, smmu_off, 0)]);
        let raw = build_iort(&[smmu, rc]);
        let iort = parse_iort(&raw).expect("valid IORT");
        assert_eq!(iort.smmuv3_nodes().count(), 1);
        let (found, sid) = iort.map_pci_requester(0, 0x0008).expect("mapped");
        assert_eq!(found.base_address, 0x0905_0000);
        assert_eq!(found.event_gsiv, 74);
        assert_eq!(sid, 0x0008);
        assert!(iort.map_pci_requester(1, 0x0008).is_none());
    }

    #[test]
    fn rejects_malformed_iort_and_survives_corruption_sweep() {
        let smmu_off = IORT_HEADER as u32;
        let base = build_iort(&[
            smmuv3_node(0x0905_0000, 74),
            pci_rc_node(0, &[(0x0000, 0x00FF, 0x0100, smmu_off, 0)]),
        ]);
        for cut in 0..base.len() {
            assert!(parse_iort(&base[..cut]).is_none());
        }
        // Unaligned SMMUv3 MMIO base rejected.
        let bad = build_iort(&[smmuv3_node(0x0905_0001, 74)]);
        assert!(parse_iort(&bad).is_none());
        // Deterministic corruption sweep never panics.
        for i in 0..base.len() {
            for delta in [0x01u8, 0x40, 0xFF] {
                let mut mutated = base.clone();
                mutated[i] ^= delta;
                if let Some(parsed) = parse_iort(&mutated) {
                    let _ = parsed.smmuv3_nodes().count();
                    let _ = parsed.map_pci_requester(0, 0x0008);
                }
            }
        }
    }
}
