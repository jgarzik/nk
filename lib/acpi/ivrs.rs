//! AMD-Vi ACPI `IVRS` (I/O Virtualization Reporting Structure) table parser.
//!
//! Reference: AMD I/O Virtualization Technology (IOMMU) Specification Rev 3.0x,
//! Section 5.2 ("ACPI Tables"). Untrusted firmware input: every offset, length,
//! and arithmetic operation is checked without panicking.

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

use crate::{u16_at, u32_at, u64_at};

/// Fixed `IVRS` table header length (36-byte SDT header + 4-byte `IVinfo` + 8 reserved).
pub const IVRS_HEADER: usize = 48;

/// `IVinfo` bit 0: IOMMU Extended Feature Register (`EFR`) supported.
pub const IVINFO_EFR_SUP: u32 = 1 << 0;
/// `IVinfo` bit 1: pre-boot DMA remapping supported.
pub const IVINFO_DMA_REMAP_SUP: u32 = 1 << 1;

/// IVDB block type: Legacy IVHD (24-byte fixed header).
pub const TYPE_IVHD_10: u8 = 0x10;
/// IVDB block type: IVHD rev 1 with EFR image (40-byte fixed header).
pub const TYPE_IVHD_11: u8 = 0x11;
/// IVDB block type: IVHD rev 2 with EFR + EFR2 image (40-byte fixed header).
pub const TYPE_IVHD_40: u8 = 0x40;

/// IVDB block type: IVMD applying to all devices.
pub const TYPE_IVMD_ALL: u8 = 0x20;
/// IVDB block type: IVMD applying to a single specified `DeviceID`.
pub const TYPE_IVMD_SPECIFIED: u8 = 0x21;
/// IVDB block type: IVMD applying to a range `device_id..=aux_data`.
pub const TYPE_IVMD_RANGE: u8 = 0x22;

/// Fixed header length of `IVHD` type `0x10`.
const IVHD_10_HEADER: usize = 24;
/// Fixed header length of `IVHD` types `0x11` and `0x40`.
const IVHD_EFR_HEADER: usize = 40;
/// Fixed length of an `IVMD` (`0x20`/`0x21`/`0x22`) block.
const IVMD_LEN: usize = 32;

/// `IVHD.Flags` bits.
pub const IVHD_FLAG_HT_TUN_EN: u8 = 1 << 0;
pub const IVHD_FLAG_PASS_PW: u8 = 1 << 1;
pub const IVHD_FLAG_RES_PASS_PW: u8 = 1 << 2;
pub const IVHD_FLAG_ISOC: u8 = 1 << 3;
pub const IVHD_FLAG_IOTLB_SUP: u8 = 1 << 4;
pub const IVHD_FLAG_COHERENT: u8 = 1 << 5;
pub const IVHD_FLAG_PREF_SUP: u8 = 1 << 6;
pub const IVHD_FLAG_PPR_SUP: u8 = 1 << 7;

/// `IVMD.Flags` bits.
pub const IVMD_FLAG_UNITY: u8 = 1 << 0;
pub const IVMD_FLAG_IR: u8 = 1 << 1;
pub const IVMD_FLAG_IW: u8 = 1 << 2;
pub const IVMD_FLAG_EXCLUSION: u8 = 1 << 3;

/// `IVHD` device entry types.
pub const DEV_PAD4: u8 = 0x01;
pub const DEV_ALL: u8 = 0x02;
pub const DEV_SELECT: u8 = 0x03;
pub const DEV_START_OF_RANGE: u8 = 0x04;
pub const DEV_END_OF_RANGE: u8 = 0x05;
pub const DEV_PAD8: u8 = 0x40;
pub const DEV_ALIAS_SELECT: u8 = 0x42;
pub const DEV_ALIAS_START_OF_RANGE: u8 = 0x43;
pub const DEV_EXT_SELECT: u8 = 0x46;
pub const DEV_EXT_START_OF_RANGE: u8 = 0x47;
pub const DEV_SPECIAL_DEVICE: u8 = 0x48;
pub const DEV_ACPI_HID: u8 = 0xF0;

/// `SpecialDevice` variety field (`0x48` entry, byte 7).
pub const SPECIAL_VARIETY_IOAPIC: u8 = 0x01;
pub const SPECIAL_VARIETY_HPET: u8 = 0x02;

/// Decoded `IVHD` device entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IvhdDeviceEntry<'a> {
    Pad4,
    All {
        dte_setting: u8,
    },
    Select {
        device_id: u16,
        dte_setting: u8,
    },
    StartOfRange {
        device_id: u16,
        dte_setting: u8,
    },
    EndOfRange {
        device_id: u16,
    },
    Pad8,
    AliasSelect {
        device_id: u16,
        alias_id: u16,
        dte_setting: u8,
    },
    AliasStartOfRange {
        device_id: u16,
        alias_id: u16,
        dte_setting: u8,
    },
    ExtendedSelect {
        device_id: u16,
        dte_setting: u8,
        extended_setting: u32,
    },
    ExtendedStartOfRange {
        device_id: u16,
        dte_setting: u8,
        extended_setting: u32,
    },
    SpecialDevice {
        handle: u8,
        device_id: u16,
        variety: u8,
        dte_setting: u8,
    },
    AcpiHid {
        device_id: u16,
        dte_setting: u8,
        hid: [u8; 8],
        cid: [u8; 8],
        uid_format: u8,
        uid: &'a [u8],
    },
    Other {
        kind: u8,
        device_id: u16,
    },
}

/// Compute the byte length of the `IVHD` device entry starting at `rest`.
fn ivhd_entry_len(rest: &[u8]) -> Option<usize> {
    let kind = *rest.first()?;
    match kind {
        0x00 => None,
        0x01..=0x3F => Some(4),
        0x40..=0x7F => Some(8),
        0x80..=0xBF => Some(16),
        0xC0..=0xEF => Some(32),
        DEV_ACPI_HID => {
            let uid_len = usize::from(*rest.get(21)?);
            22usize.checked_add(uid_len)
        }
        _ => None,
    }
}

fn validate_ivhd_devices(mut rest: &[u8]) -> bool {
    let mut in_range = false;
    while !rest.is_empty() {
        let Some(&kind) = rest.first() else {
            return false;
        };
        let Some(len) = ivhd_entry_len(rest) else {
            return false;
        };
        if len > rest.len() {
            return false;
        }
        match kind {
            DEV_START_OF_RANGE | DEV_ALIAS_START_OF_RANGE | DEV_EXT_START_OF_RANGE => {
                if in_range {
                    return false;
                }
                in_range = true;
            }
            DEV_END_OF_RANGE => {
                if !in_range {
                    return false;
                }
                in_range = false;
            }
            _ => {}
        }
        let Some(next) = rest.get(len..) else {
            return false;
        };
        rest = next;
    }
    !in_range
}

fn decode_ivhd_device(entry: &[u8]) -> Option<IvhdDeviceEntry<'_>> {
    let kind = *entry.first()?;
    let device_id = u16_at(entry, 1)?;
    let dte_setting = *entry.get(3)?;
    Some(match kind {
        DEV_PAD4 => IvhdDeviceEntry::Pad4,
        DEV_ALL => IvhdDeviceEntry::All { dte_setting },
        DEV_SELECT => IvhdDeviceEntry::Select {
            device_id,
            dte_setting,
        },
        DEV_START_OF_RANGE => IvhdDeviceEntry::StartOfRange {
            device_id,
            dte_setting,
        },
        DEV_END_OF_RANGE => IvhdDeviceEntry::EndOfRange { device_id },
        DEV_PAD8 => IvhdDeviceEntry::Pad8,
        DEV_ALIAS_SELECT => IvhdDeviceEntry::AliasSelect {
            device_id,
            alias_id: u16_at(entry, 5)?,
            dte_setting,
        },
        DEV_ALIAS_START_OF_RANGE => IvhdDeviceEntry::AliasStartOfRange {
            device_id,
            alias_id: u16_at(entry, 5)?,
            dte_setting,
        },
        DEV_EXT_SELECT => IvhdDeviceEntry::ExtendedSelect {
            device_id,
            dte_setting,
            extended_setting: u32_at(entry, 4)?,
        },
        DEV_EXT_START_OF_RANGE => IvhdDeviceEntry::ExtendedStartOfRange {
            device_id,
            dte_setting,
            extended_setting: u32_at(entry, 4)?,
        },
        DEV_SPECIAL_DEVICE => IvhdDeviceEntry::SpecialDevice {
            handle: *entry.get(4)?,
            device_id: u16_at(entry, 5)?,
            variety: *entry.get(7)?,
            dte_setting,
        },
        DEV_ACPI_HID => {
            let mut hid = [0u8; 8];
            let mut cid = [0u8; 8];
            hid.copy_from_slice(entry.get(4..12)?);
            cid.copy_from_slice(entry.get(12..20)?);
            let uid_format = *entry.get(20)?;
            let uid_len = usize::from(*entry.get(21)?);
            let uid_end = 22usize.checked_add(uid_len)?;
            let uid = entry.get(22..uid_end)?;
            IvhdDeviceEntry::AcpiHid {
                device_id,
                dte_setting,
                hid,
                cid,
                uid_format,
                uid,
            }
        }
        other => IvhdDeviceEntry::Other {
            kind: other,
            device_id,
        },
    })
}

/// Iterator over validated `IVHD` device entries.
#[derive(Clone, Copy)]
pub struct IvhdDevices<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for IvhdDevices<'a> {
    type Item = IvhdDeviceEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let len = ivhd_entry_len(self.rest)?;
        let entry = self.rest.get(..len)?;
        self.rest = self.rest.get(len..)?;
        decode_ivhd_device(entry)
    }
}

/// One I/O Virtualization Hardware Definition (`IVHD`) unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ivhd<'a> {
    /// Block type: `0x10`, `0x11`, or `0x40`.
    pub kind: u8,
    pub flags: u8,
    /// PCI `DeviceID` (`(bus << 8) | (dev << 3) | func`) of the IOMMU itself.
    pub device_id: u16,
    /// PCI capability offset of the IOMMU capability block.
    pub capability_offset: u16,
    /// 4 KiB-aligned MMIO base physical address of this IOMMU unit.
    pub iommu_base_address: u64,
    pub pci_segment_group: u16,
    pub iommu_info: u16,
    pub iommu_attributes: u32,
    /// Extended Feature Register image (`0` for type `0x10`).
    pub efr_image: u64,
    /// Extended Feature Register 2 image (`0` for types `0x10` and `0x11`).
    pub efr_image2: u64,
    devices: &'a [u8],
}

impl<'a> Ivhd<'a> {
    /// Precedence rank for duplicate `iommu_base_address` entries: `0x40 > 0x11 > 0x10`.
    const fn priority(&self) -> u8 {
        match self.kind {
            TYPE_IVHD_40 => 3,
            TYPE_IVHD_11 => 2,
            TYPE_IVHD_10 => 1,
            _ => 0,
        }
    }

    /// True if firmware marked this unit's table walks cache-coherent.
    pub const fn coherent(&self) -> bool {
        (self.flags & IVHD_FLAG_COHERENT) != 0
    }

    /// True if firmware advertised IOTLB support on this unit.
    pub const fn iotlb_supported(&self) -> bool {
        (self.flags & IVHD_FLAG_IOTLB_SUP) != 0
    }

    /// Iterator over every device entry in this `IVHD` block.
    pub fn devices(&self) -> IvhdDevices<'a> {
        IvhdDevices { rest: self.devices }
    }

    /// True if this `IVHD` unit governs PCI `device_id` (on its segment).
    pub fn covers_device_id(&self, target: u16) -> bool {
        let mut range_start: Option<u16> = None;
        for entry in self.devices() {
            match entry {
                IvhdDeviceEntry::All { .. } => return true,
                IvhdDeviceEntry::Select { device_id, .. }
                | IvhdDeviceEntry::AliasSelect { device_id, .. }
                | IvhdDeviceEntry::ExtendedSelect { device_id, .. }
                | IvhdDeviceEntry::AcpiHid { device_id, .. } => {
                    if device_id == target {
                        return true;
                    }
                }
                IvhdDeviceEntry::StartOfRange { device_id, .. }
                | IvhdDeviceEntry::AliasStartOfRange { device_id, .. }
                | IvhdDeviceEntry::ExtendedStartOfRange { device_id, .. } => {
                    range_start = Some(device_id);
                }
                IvhdDeviceEntry::EndOfRange { device_id: end } => {
                    if let Some(start) = range_start.take()
                        && target >= start
                        && target <= end
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// Look up the PCI Requester ID (`DeviceID`) assigned to `SpecialDevice`
    /// with `variety` (`SPECIAL_VARIETY_IOAPIC` / `SPECIAL_VARIETY_HPET`) and
    /// `handle` (IOAPIC ID / HPET ID).
    pub fn special_device_id(&self, variety: u8, handle: u8) -> Option<u16> {
        for entry in self.devices() {
            if let IvhdDeviceEntry::SpecialDevice {
                handle: h,
                device_id,
                variety: v,
                ..
            } = entry
                && v == variety
                && h == handle
            {
                return Some(device_id);
            }
        }
        None
    }

    /// Resolve a DMA alias `DeviceID` for `target`, if an `AliasSelect` or
    /// `AliasStartOfRange..=EndOfRange` entry maps `target` to another ID.
    pub fn alias_for(&self, target: u16) -> Option<u16> {
        let mut alias_range: Option<(u16, u16)> = None;
        for entry in self.devices() {
            match entry {
                IvhdDeviceEntry::AliasSelect {
                    device_id,
                    alias_id,
                    ..
                } if device_id == target => return Some(alias_id),
                IvhdDeviceEntry::AliasStartOfRange {
                    device_id,
                    alias_id,
                    ..
                } => alias_range = Some((device_id, alias_id)),
                IvhdDeviceEntry::EndOfRange { device_id: end } => {
                    if let Some((start, alias_id)) = alias_range.take()
                        && target >= start
                        && target <= end
                    {
                        return Some(alias_id);
                    }
                }
                _ => {}
            }
        }
        None
    }
}

/// One I/O Virtualization Memory Definition (`IVMD`) reserved memory block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ivmd {
    /// `TYPE_IVMD_ALL` (`0x20`), `TYPE_IVMD_SPECIFIED` (`0x21`), or `TYPE_IVMD_RANGE` (`0x22`).
    pub kind: u8,
    pub flags: u8,
    /// Target `DeviceID` (for `0x21`) or range start `DeviceID` (for `0x22`).
    pub device_id: u16,
    /// Range end `DeviceID` (inclusive, for `0x22`).
    pub aux_data: u16,
    pub start_address: u64,
    pub memory_length: u64,
}

impl Ivmd {
    pub const fn unity(&self) -> bool {
        (self.flags & IVMD_FLAG_UNITY) != 0
    }

    pub const fn readable(&self) -> bool {
        (self.flags & IVMD_FLAG_IR) != 0
    }

    pub const fn writable(&self) -> bool {
        (self.flags & IVMD_FLAG_IW) != 0
    }

    pub const fn exclusion_range(&self) -> bool {
        (self.flags & IVMD_FLAG_EXCLUSION) != 0
    }

    /// Inclusive physical end address (`start_address + memory_length - 1`),
    /// or `None` if `memory_length == 0` or addition overflows.
    pub const fn limit_inclusive(&self) -> Option<u64> {
        let Some(last_off) = self.memory_length.checked_sub(1) else {
            return None;
        };
        self.start_address.checked_add(last_off)
    }

    /// True if this `IVMD` block applies to PCI `device_id`.
    pub const fn applies_to_device_id(&self, target: u16) -> bool {
        match self.kind {
            TYPE_IVMD_ALL => true,
            TYPE_IVMD_SPECIFIED => target == self.device_id,
            TYPE_IVMD_RANGE => target >= self.device_id && target <= self.aux_data,
            _ => false,
        }
    }
}

/// Validated ACPI `IVRS` table.
#[derive(Debug, Clone, Copy)]
pub struct Ivrs<'a> {
    iv_info: u32,
    entries: &'a [u8],
}

fn ivhd_header_len(kind: u8) -> Option<usize> {
    match kind {
        TYPE_IVHD_10 => Some(IVHD_10_HEADER),
        TYPE_IVHD_11 | TYPE_IVHD_40 => Some(IVHD_EFR_HEADER),
        _ => None,
    }
}

fn decode_ivhd(kind: u8, block: &[u8]) -> Option<Ivhd<'_>> {
    let hdr_len = ivhd_header_len(kind)?;
    let (efr_image, efr_image2) = if hdr_len == IVHD_EFR_HEADER {
        (u64_at(block, 24)?, u64_at(block, 32)?)
    } else {
        (0, 0)
    };
    Some(Ivhd {
        kind,
        flags: *block.get(1)?,
        device_id: u16_at(block, 4)?,
        capability_offset: u16_at(block, 6)?,
        iommu_base_address: u64_at(block, 8)?,
        pci_segment_group: u16_at(block, 16)?,
        iommu_info: u16_at(block, 18)?,
        iommu_attributes: u32_at(block, 20)?,
        efr_image,
        efr_image2,
        devices: block.get(hdr_len..)?,
    })
}

/// Parse and strictly validate an ACPI `IVRS` table. Returns `None` if the
/// header, any `IVHD`/`IVMD` block, or any `IVHD` device entry is malformed.
pub fn parse_ivrs(table: &[u8]) -> Option<Ivrs<'_>> {
    if table.len() < IVRS_HEADER || table.get(0..4)? != b"IVRS" {
        return None;
    }
    let declared_len = usize::try_from(u32_at(table, 4)?).ok()?;
    if declared_len < IVRS_HEADER || declared_len > table.len() {
        return None;
    }
    let iv_info = u32_at(table, 36)?;
    let entries = table.get(IVRS_HEADER..declared_len)?;

    let mut rest = entries;
    while !rest.is_empty() {
        let kind = *rest.first()?;
        let len = usize::from(u16_at(rest, 2)?);
        if len < 4 || len > rest.len() {
            return None;
        }
        let block = rest.get(..len)?;
        match kind {
            TYPE_IVHD_10 | TYPE_IVHD_11 | TYPE_IVHD_40 => {
                let hdr_len = ivhd_header_len(kind)?;
                if len < hdr_len {
                    return None;
                }
                let mmio_base = u64_at(block, 8)?;
                if mmio_base == 0 || (mmio_base & 0xFFF) != 0 {
                    return None;
                }
                if !validate_ivhd_devices(block.get(hdr_len..)?) {
                    return None;
                }
            }
            TYPE_IVMD_ALL | TYPE_IVMD_SPECIFIED | TYPE_IVMD_RANGE => {
                if len < IVMD_LEN {
                    return None;
                }
                let dev_id = u16_at(block, 4)?;
                let aux = u16_at(block, 6)?;
                if kind == TYPE_IVMD_RANGE && aux < dev_id {
                    return None;
                }
                let start = u64_at(block, 16)?;
                let mem_len = u64_at(block, 24)?;
                if mem_len == 0 {
                    return None;
                }
                let last_off = mem_len.checked_sub(1)?;
                let _ = start.checked_add(last_off)?;
            }
            _ => {}
        }
        rest = rest.get(len..)?;
    }

    Some(Ivrs { iv_info, entries })
}

impl<'a> Ivrs<'a> {
    /// Raw 32-bit `IVinfo` field from offset 36.
    pub const fn iv_info(&self) -> u32 {
        self.iv_info
    }

    /// True if `IVinfo.EFRSup` (bit 0) is set.
    pub const fn efr_supported(&self) -> bool {
        (self.iv_info & IVINFO_EFR_SUP) != 0
    }

    /// True if `IVinfo.DmaRemapSup` (bit 1) is set.
    pub const fn dma_remap_supported(&self) -> bool {
        (self.iv_info & IVINFO_DMA_REMAP_SUP) != 0
    }

    /// `IVinfo.GVAsize` (bits `[7:5]`).
    pub const fn gva_size(&self) -> u8 {
        ((self.iv_info >> 5) & 0x7) as u8
    }

    /// `IVinfo.PAsize` (bits `[14:8]`).
    pub const fn pa_size(&self) -> u8 {
        ((self.iv_info >> 8) & 0x7F) as u8
    }

    /// `IVinfo.VAsize` (bits `[21:15]`).
    pub const fn va_size(&self) -> u8 {
        ((self.iv_info >> 15) & 0x7F) as u8
    }

    /// Iterator over every raw `IVHD` block (`0x10`, `0x11`, `0x40`) in table order.
    pub fn all_ivhds(&self) -> impl Iterator<Item = Ivhd<'a>> + 'a {
        IvrsRawIter { rest: self.entries }.filter_map(|(kind, block)| decode_ivhd(kind, block))
    }

    /// Iterator over deduplicated `IVHD` units: when firmware emits multiple
    /// `IVHD` blocks for the same `(pci_segment_group, iommu_base_address)`
    /// (for example a legacy `0x10` plus an EFR `0x11`/`0x40`), yields only the
    /// highest-priority block (`0x40` > `0x11` > `0x10`, first wins on tie).
    pub fn ivhds(&self) -> impl Iterator<Item = Ivhd<'a>> + 'a {
        let entries = self.entries;
        self.all_ivhds()
            .enumerate()
            .filter(move |&(idx, candidate)| {
                let mut better_or_earlier_tie = false;
                for (other_idx, other) in (IvrsRawIter { rest: entries })
                    .filter_map(|(kind, block)| decode_ivhd(kind, block))
                    .enumerate()
                {
                    if other_idx == idx {
                        continue;
                    }
                    if other.pci_segment_group == candidate.pci_segment_group
                        && other.iommu_base_address == candidate.iommu_base_address
                        && (other.priority() > candidate.priority()
                            || (other.priority() == candidate.priority() && other_idx < idx))
                    {
                        better_or_earlier_tie = true;
                        break;
                    }
                }
                !better_or_earlier_tie
            })
            .map(|(_, ivhd)| ivhd)
    }

    /// Iterator over every `IVMD` reserved memory block (`0x20`, `0x21`, `0x22`).
    pub fn ivmds(&self) -> impl Iterator<Item = Ivmd> + 'a {
        IvrsRawIter { rest: self.entries }.filter_map(|(kind, block)| {
            if !matches!(kind, TYPE_IVMD_ALL | TYPE_IVMD_SPECIFIED | TYPE_IVMD_RANGE) {
                return None;
            }
            Some(Ivmd {
                kind,
                flags: *block.get(1)?,
                device_id: u16_at(block, 4)?,
                aux_data: u16_at(block, 6)?,
                start_address: u64_at(block, 16)?,
                memory_length: u64_at(block, 24)?,
            })
        })
    }

    /// Find the preferred `IVHD` unit governing `(segment, device_id)`.
    pub fn ivhd_for_device(&self, segment: u16, device_id: u16) -> Option<Ivhd<'a>> {
        self.ivhds()
            .find(|u| u.pci_segment_group == segment && u.covers_device_id(device_id))
    }
}

struct IvrsRawIter<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for IvrsRawIter<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let kind = *self.rest.first()?;
        let len = usize::from(u16_at(self.rest, 2)?);
        let block = self.rest.get(..len)?;
        self.rest = self.rest.get(len..)?;
        Some((kind, block))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ivrs(iv_info: u32, blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![0u8; 12];
        body[0..4].copy_from_slice(&iv_info.to_le_bytes());
        for b in blocks {
            body.extend_from_slice(b);
        }
        let len = (36 + body.len()) as u32;
        let mut t = vec![0u8; 36];
        t[0..4].copy_from_slice(b"IVRS");
        t[4..8].copy_from_slice(&len.to_le_bytes());
        t.extend_from_slice(&body);
        let sum = t.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        t[9] = 0u8.wrapping_sub(sum);
        t
    }

    #[allow(clippy::too_many_arguments)]
    fn ivhd_block(
        kind: u8,
        flags: u8,
        dev_id: u16,
        cap_off: u16,
        base: u64,
        seg: u16,
        info: u16,
        efr: u64,
        devs: &[Vec<u8>],
    ) -> Vec<u8> {
        let hdr_len = if kind == TYPE_IVHD_10 { 24 } else { 40 };
        let mut b = vec![0u8; hdr_len];
        b[0] = kind;
        b[1] = flags;
        b[4..6].copy_from_slice(&dev_id.to_le_bytes());
        b[6..8].copy_from_slice(&cap_off.to_le_bytes());
        b[8..16].copy_from_slice(&base.to_le_bytes());
        b[16..18].copy_from_slice(&seg.to_le_bytes());
        b[18..20].copy_from_slice(&info.to_le_bytes());
        if hdr_len == 40 {
            b[24..32].copy_from_slice(&efr.to_le_bytes());
        }
        for d in devs {
            b.extend_from_slice(d);
        }
        let len = b.len() as u16;
        b[2..4].copy_from_slice(&len.to_le_bytes());
        b
    }

    fn ivmd_block(kind: u8, flags: u8, dev_id: u16, aux: u16, start: u64, mem_len: u64) -> Vec<u8> {
        let mut b = vec![0u8; IVMD_LEN];
        b[0] = kind;
        b[1] = flags;
        b[2..4].copy_from_slice(&(IVMD_LEN as u16).to_le_bytes());
        b[4..6].copy_from_slice(&dev_id.to_le_bytes());
        b[6..8].copy_from_slice(&aux.to_le_bytes());
        b[16..24].copy_from_slice(&start.to_le_bytes());
        b[24..32].copy_from_slice(&mem_len.to_le_bytes());
        b
    }

    fn dev4(kind: u8, dev_id: u16, dte: u8) -> Vec<u8> {
        let [lo, hi] = dev_id.to_le_bytes();
        vec![kind, lo, hi, dte]
    }

    fn dev_alias(kind: u8, dev_id: u16, alias_id: u16, dte: u8) -> Vec<u8> {
        let [d0, d1] = dev_id.to_le_bytes();
        let [a0, a1] = alias_id.to_le_bytes();
        vec![kind, d0, d1, dte, 0, a0, a1, 0]
    }

    fn dev_ext(kind: u8, dev_id: u16, dte: u8, ext: u32) -> Vec<u8> {
        let [d0, d1] = dev_id.to_le_bytes();
        let e = ext.to_le_bytes();
        vec![kind, d0, d1, dte, e[0], e[1], e[2], e[3]]
    }

    fn dev_special(handle: u8, dev_id: u16, variety: u8, dte: u8) -> Vec<u8> {
        let [d0, d1] = dev_id.to_le_bytes();
        vec![DEV_SPECIAL_DEVICE, 0, 0, dte, handle, d0, d1, variety]
    }

    fn dev_acpi_hid(dev_id: u16, hid: &[u8; 8], cid: &[u8; 8], uid: &[u8]) -> Vec<u8> {
        let [d0, d1] = dev_id.to_le_bytes();
        let mut v = vec![DEV_ACPI_HID, d0, d1, 0];
        v.extend_from_slice(hid);
        v.extend_from_slice(cid);
        v.push(2); // string UID
        v.push(uid.len() as u8);
        v.extend_from_slice(uid);
        v
    }

    #[test]
    fn parses_ivhd_types_deduplicates_and_decodes_devices() {
        // IVinfo: EFRSup=1, GVAsize=2, PAsize=48, VAsize=48.
        let iv_info = IVINFO_EFR_SUP | (2 << 5) | (48 << 8) | (48 << 15);
        let legacy = ivhd_block(
            TYPE_IVHD_10,
            IVHD_FLAG_COHERENT,
            0x0002,
            0x40,
            0xFED8_0000,
            0,
            0,
            0,
            &[dev4(DEV_ALL, 0, 0)],
        );
        let rev2 = ivhd_block(
            TYPE_IVHD_40,
            IVHD_FLAG_COHERENT | IVHD_FLAG_IOTLB_SUP,
            0x0002,
            0x40,
            0xFED8_0000,
            0,
            0x0001,
            0x0000_0000_0020_2222,
            &[
                dev4(DEV_PAD4, 0, 0),
                dev4(DEV_START_OF_RANGE, 0x0000, 0),
                dev4(DEV_END_OF_RANGE, 0x00FF, 0),
                dev_alias(DEV_ALIAS_SELECT, 0x0108, 0x0100, 0x01),
                dev_alias(DEV_ALIAS_START_OF_RANGE, 0x0200, 0x0200, 0),
                dev4(DEV_END_OF_RANGE, 0x0207, 0),
                dev_ext(DEV_EXT_SELECT, 0x0300, 0, 0x1234_5678),
                dev_special(0, 0x00A0, SPECIAL_VARIETY_IOAPIC, 0),
                dev_special(0, 0x00A1, SPECIAL_VARIETY_HPET, 0),
                dev_acpi_hid(0x0400, b"AMDI0020", b"PNP0C02\0", b"0"),
            ],
        );
        let second_unit = ivhd_block(
            TYPE_IVHD_11,
            0,
            0x0010,
            0x40,
            0xFED9_0000,
            1,
            0,
            0x1234,
            &[dev4(DEV_SELECT, 0x0020, 0)],
        );
        let m_all = ivmd_block(
            TYPE_IVMD_ALL,
            IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW,
            0,
            0,
            0x000E_0000,
            0x1_0000,
        );
        let m_spec = ivmd_block(
            TYPE_IVMD_SPECIFIED,
            IVMD_FLAG_UNITY | IVMD_FLAG_IR,
            0x0020,
            0,
            0x0010_0000,
            0x2000,
        );
        let m_range = ivmd_block(
            TYPE_IVMD_RANGE,
            IVMD_FLAG_EXCLUSION,
            0x0100,
            0x01FF,
            0x0020_0000,
            0x4000,
        );

        let raw = build_ivrs(
            iv_info,
            &[legacy, rev2, second_unit, m_all, m_spec, m_range],
        );
        let ivrs = parse_ivrs(&raw).expect("valid IVRS");
        assert!(ivrs.efr_supported());
        assert!(!ivrs.dma_remap_supported());
        assert_eq!(ivrs.gva_size(), 2);
        assert_eq!(ivrs.pa_size(), 48);
        assert_eq!(ivrs.va_size(), 48);

        // Raw has 3 IVHDs; deduplicated has 2 and prefers 0x40 over 0x10.
        assert_eq!(ivrs.all_ivhds().count(), 3);
        let units: Vec<_> = ivrs.ivhds().collect();
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].kind, TYPE_IVHD_40);
        assert_eq!(units[0].iommu_base_address, 0xFED8_0000);
        assert_eq!(units[0].efr_image, 0x0000_0000_0020_2222);
        assert!(units[0].coherent());
        assert!(units[0].iotlb_supported());
        assert_eq!(units[1].kind, TYPE_IVHD_11);
        assert_eq!(units[1].pci_segment_group, 1);

        // Device coverage, aliases, special devices, ACPI HID.
        assert!(units[0].covers_device_id(0x0020));
        assert!(units[0].covers_device_id(0x0108));
        assert!(units[0].covers_device_id(0x0205));
        assert!(units[0].covers_device_id(0x0300));
        assert!(units[0].covers_device_id(0x0400));
        assert!(!units[0].covers_device_id(0x0500));
        assert_eq!(units[0].alias_for(0x0108), Some(0x0100));
        assert_eq!(units[0].alias_for(0x0205), Some(0x0200));
        assert_eq!(units[0].alias_for(0x0020), None);
        assert_eq!(
            units[0].special_device_id(SPECIAL_VARIETY_IOAPIC, 0),
            Some(0x00A0)
        );
        assert_eq!(
            units[0].special_device_id(SPECIAL_VARIETY_HPET, 0),
            Some(0x00A1)
        );
        assert_eq!(
            ivrs.ivhd_for_device(1, 0x0020)
                .map(|u| u.iommu_base_address),
            Some(0xFED9_0000)
        );
        assert!(ivrs.ivhd_for_device(1, 0x0021).is_none());

        // IVMD blocks.
        let ivmds: Vec<_> = ivrs.ivmds().collect();
        assert_eq!(ivmds.len(), 3);
        assert!(ivmds[0].unity() && ivmds[0].readable() && ivmds[0].writable());
        assert!(ivmds[0].applies_to_device_id(0xFFFF));
        assert_eq!(ivmds[0].limit_inclusive(), Some(0x000E_FFFF));
        assert!(ivmds[1].applies_to_device_id(0x0020));
        assert!(!ivmds[1].applies_to_device_id(0x0021));
        assert!(ivmds[2].exclusion_range());
        assert!(ivmds[2].applies_to_device_id(0x0180));
        assert!(!ivmds[2].applies_to_device_id(0x0200));
    }

    #[test]
    fn rejects_malformed_ivrs_and_survives_corruption_sweep() {
        let base = build_ivrs(
            IVINFO_EFR_SUP,
            &[
                ivhd_block(
                    TYPE_IVHD_40,
                    IVHD_FLAG_COHERENT,
                    0x0002,
                    0x40,
                    0xFED8_0000,
                    0,
                    0,
                    0,
                    &[
                        dev4(DEV_START_OF_RANGE, 0x0000, 0),
                        dev4(DEV_END_OF_RANGE, 0x00FF, 0),
                        dev_special(0, 0x00A0, SPECIAL_VARIETY_IOAPIC, 0),
                        dev_acpi_hid(0x0100, b"AMDI0020", b"PNP0C02\0", b"1"),
                    ],
                ),
                ivmd_block(
                    TYPE_IVMD_RANGE,
                    IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW,
                    0x0010,
                    0x0020,
                    0x1000,
                    0x2000,
                ),
            ],
        );

        // Every truncation fails cleanly without panicking.
        for cut in 0..base.len() {
            assert!(parse_ivrs(&base[..cut]).is_none());
        }

        // Unaligned IVHD MMIO base rejected.
        let bad_align = build_ivrs(
            0,
            &[ivhd_block(TYPE_IVHD_10, 0, 0, 0, 0xFED8_0001, 0, 0, 0, &[])],
        );
        assert!(parse_ivrs(&bad_align).is_none());

        // Unterminated StartOfRange rejected.
        let bad_range = build_ivrs(
            0,
            &[ivhd_block(
                TYPE_IVHD_10,
                0,
                0,
                0,
                0xFED8_0000,
                0,
                0,
                0,
                &[dev4(DEV_START_OF_RANGE, 0x0010, 0)],
            )],
        );
        assert!(parse_ivrs(&bad_range).is_none());

        // Inverted IVMD range rejected.
        let bad_ivmd = build_ivrs(
            0,
            &[ivmd_block(
                TYPE_IVMD_RANGE,
                IVMD_FLAG_UNITY,
                0x0030,
                0x0010,
                0x1000,
                0x1000,
            )],
        );
        assert!(parse_ivrs(&bad_ivmd).is_none());

        // Zero-length IVMD rejected.
        let zero_ivmd = build_ivrs(
            0,
            &[ivmd_block(TYPE_IVMD_ALL, IVMD_FLAG_UNITY, 0, 0, 0x1000, 0)],
        );
        assert!(parse_ivrs(&zero_ivmd).is_none());

        // Deterministic single-byte corruption sweep never panics.
        for i in 0..base.len() {
            for delta in [0x01u8, 0x80, 0xFF] {
                let mut mutated = base.clone();
                mutated[i] ^= delta;
                if let Some(parsed) = parse_ivrs(&mutated) {
                    for u in parsed.ivhds() {
                        let _ = u.devices().count();
                        let _ = u.covers_device_id(0x0020);
                        let _ = u.special_device_id(SPECIAL_VARIETY_IOAPIC, 0);
                        let _ = u.alias_for(0x0020);
                    }
                    let _ = parsed.ivmds().count();
                }
            }
        }
    }
}
