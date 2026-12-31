//! ACPI `IVRS` (I/O Virtualization Reporting Structure) parser: where a
//! machine's AMD I/O virtualization units (AMD-Vi) are, which devices each
//! one serves and under which source identifier, and which memory firmware
//! needs kept mapped for a device.
//!
//! Layouts are those of the AMD I/O Virtualization Technology (IOMMU)
//! Specification (publication 48882), section 5.2. The table is untrusted
//! firmware input: every offset and length is checked and nothing panics.
//!
//! NK's choices where the specification leaves one:
//! - A table with a malformed block, an unterminated or inverted range, or
//!   a variable-length device entry of a type the specification does not
//!   define (its length cannot be known) is rejected whole.
//! - A reserved fixed-length device entry is skipped by its length.
//! - An `IVMD` belongs to the PCI segment group it names; a type `20h`
//!   block, which names none, belongs to the segment of the `IVHD` it
//!   follows.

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

/// Length of the `IVRS` header: the ACPI table header, `IVinfo`, 8 reserved bytes.
pub const IVRS_HEADER: usize = 48;

/// `IVinfo` bit 0: the Extended Feature Register (MMIO offset `0030h`) exists.
const IVINFO_EFR_SUP: u32 = 1 << 0;

/// `IVHD` block types.
pub const TYPE_IVHD_10: u8 = 0x10;
pub const TYPE_IVHD_11: u8 = 0x11;
pub const TYPE_IVHD_40: u8 = 0x40;

/// `IVMD` block types: all devices, one device, a range of devices.
pub const TYPE_IVMD_ALL: u8 = 0x20;
pub const TYPE_IVMD_SPECIFIED: u8 = 0x21;
pub const TYPE_IVMD_RANGE: u8 = 0x22;

const IVHD_10_HEADER: usize = 24;
const IVHD_EFR_HEADER: usize = 40;

/// `IVHD` flags: firmware's recommended settings for the control register
/// bits of the same names.
pub const IVHD_FLAG_HT_TUN_EN: u8 = 1 << 0;
pub const IVHD_FLAG_PASS_PW: u8 = 1 << 1;
pub const IVHD_FLAG_RES_PASS_PW: u8 = 1 << 2;
pub const IVHD_FLAG_ISOC: u8 = 1 << 3;

#[cfg(test)]
pub const IVHD_FLAG_COHERENT: u8 = 1 << 5;

/// `IVMD` flags.
pub const IVMD_FLAG_UNITY: u8 = 1 << 0;
pub const IVMD_FLAG_IR: u8 = 1 << 1;
pub const IVMD_FLAG_IW: u8 = 1 << 2;
pub const IVMD_FLAG_EXCLUSION: u8 = 1 << 3;

/// `IVHD` device entry types (4-byte entries, then 8-byte, then variable).
pub const DEV_ALL: u8 = 0x01;
pub const DEV_SELECT: u8 = 0x02;
pub const DEV_START_OF_RANGE: u8 = 0x03;
pub const DEV_END_OF_RANGE: u8 = 0x04;
pub const DEV_ALIAS_SELECT: u8 = 0x42;
pub const DEV_ALIAS_START_OF_RANGE: u8 = 0x43;
pub const DEV_EXT_SELECT: u8 = 0x46;
pub const DEV_EXT_START_OF_RANGE: u8 = 0x47;
pub const DEV_SPECIAL: u8 = 0x48;
pub const DEV_ACPI_HID: u8 = 0xF0;

/// What a special device (type `48h`) is.
pub const SPECIAL_IOAPIC: u8 = 0x01;

#[cfg(test)]
pub const SPECIAL_HPET: u8 = 0x02;

/// One device entry of an `IVHD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    All {
        dte_setting: u8,
    },
    Select {
        device_id: u16,
        alias: Option<u16>,
        dte_setting: u8,
    },
    Start {
        device_id: u16,
        alias: Option<u16>,
        dte_setting: u8,
    },
    End {
        device_id: u16,
    },
    Special(SpecialDevice),
    Reserved,
}

/// The length of the device entry `rest` starts with: 4 bytes for types
/// `00h..=3Fh`, 8 for `40h..=7Fh`, and for the one defined variable-length
/// type what its own length byte says.
fn entry_len(rest: &[u8]) -> Option<usize> {
    match *rest.first()? {
        0x00..=0x3F => Some(4),
        0x40..=0x7F => Some(8),
        DEV_ACPI_HID => 22usize.checked_add(usize::from(*rest.get(21)?)),
        _ => None,
    }
}

fn decode_entry(entry: &[u8]) -> Option<Entry> {
    let device_id = u16_at(entry, 1)?;
    let dte_setting = *entry.get(3)?;
    Some(match *entry.first()? {
        DEV_ALL => Entry::All { dte_setting },
        DEV_SELECT | DEV_EXT_SELECT | DEV_ACPI_HID => Entry::Select {
            device_id,
            alias: None,
            dte_setting,
        },
        DEV_START_OF_RANGE | DEV_EXT_START_OF_RANGE => Entry::Start {
            device_id,
            alias: None,
            dte_setting,
        },
        DEV_END_OF_RANGE => Entry::End { device_id },
        DEV_ALIAS_SELECT => Entry::Select {
            device_id,
            alias: Some(u16_at(entry, 5)?),
            dte_setting,
        },
        DEV_ALIAS_START_OF_RANGE => Entry::Start {
            device_id,
            alias: Some(u16_at(entry, 5)?),
            dte_setting,
        },
        DEV_SPECIAL => Entry::Special(SpecialDevice {
            handle: *entry.get(4)?,
            device_id: u16_at(entry, 5)?,
            variety: *entry.get(7)?,
            dte_setting,
        }),
        _ => Entry::Reserved,
    })
}

#[derive(Clone, Copy)]
struct Entries<'a> {
    rest: &'a [u8],
}

impl Iterator for Entries<'_> {
    type Item = Entry;

    fn next(&mut self) -> Option<Entry> {
        let len = entry_len(self.rest)?;
        let entry = self.rest.get(..len)?;
        self.rest = self.rest.get(len..)?;
        decode_entry(entry)
    }
}

/// True if every device entry in `devices` is whole and every start of
/// range is followed at once by an end of range not below it.
fn entries_valid(devices: &[u8]) -> bool {
    let mut rest = devices;
    let mut open: Option<u16> = None;
    while !rest.is_empty() {
        let Some(len) = entry_len(rest) else {
            return false;
        };
        let (Some(entry), Some(next)) = (rest.get(..len), rest.get(len..)) else {
            return false;
        };
        match (open.take(), decode_entry(entry)) {
            (None, Some(Entry::Start { device_id, .. })) => open = Some(device_id),
            (Some(start), Some(Entry::End { device_id })) if device_id >= start => {}
            (None, Some(Entry::End { .. })) | (Some(_), _) | (_, None) => return false,
            (None, Some(_)) => {}
        }
        rest = next;
    }
    open.is_none()
}

/// Devices an `IVHD` says its unit serves: `first..=last`, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceRange {
    pub first: u16,
    pub last: u16,
    /// The identifier these devices' requests carry when it is not their
    /// own (an alias entry).
    pub alias: Option<u16>,
    /// Firmware's `DTE setting` byte for these devices: the interrupt
    /// kinds they raise that a device table entry has to let through.
    pub dte_setting: u8,
}

impl DeviceRange {
    pub const fn contains(&self, device_id: u16) -> bool {
        device_id >= self.first && device_id <= self.last
    }

    /// The identifier a request from `device_id` arrives under.
    pub const fn source_id(&self, device_id: u16) -> u16 {
        match self.alias {
            Some(alias) => alias,
            None => device_id,
        }
    }
}

/// A source of interrupts that is not a PCI function (type `48h`): an I/O
/// APIC or an HPET, and the identifier its interrupts carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpecialDevice {
    /// The I/O APIC id or the HPET number.
    pub handle: u8,
    pub device_id: u16,
    /// [`SPECIAL_IOAPIC`] or [`SPECIAL_HPET`].
    pub variety: u8,
    pub dte_setting: u8,
}

/// Firmware's `DTE setting` for the device table entry of `source`: what
/// every entry of the `IVHD` that names that source lets through it. That
/// is the narrowest range describing `source` as a device with its own
/// identifier, the alias entries whose devices arrive under it, and the
/// special devices that use it. An I/O APIC is normally a special device
/// inside a range that covers every device, and its setting is the one
/// that says which interrupt kinds the entry must pass.
#[must_use]
pub fn dte_setting_for(ranges: &[DeviceRange], specials: &[SpecialDevice], source: u16) -> u8 {
    let own = ranges
        .iter()
        .filter(|range| range.alias.is_none() && range.contains(source))
        .min_by_key(|range| range.last.abs_diff(range.first))
        .map_or(0, |range| range.dte_setting);
    let aliased = ranges
        .iter()
        .filter(|range| range.alias == Some(source))
        .fold(0, |setting, range| setting | range.dte_setting);
    let special = specials
        .iter()
        .filter(|special| special.device_id == source)
        .fold(0, |setting, special| setting | special.dte_setting);
    own | aliased | special
}

/// Iterator over the device ranges of an `IVHD`.
#[derive(Clone, Copy)]
pub struct DeviceRanges<'a> {
    entries: Entries<'a>,
}

impl Iterator for DeviceRanges<'_> {
    type Item = DeviceRange;

    fn next(&mut self) -> Option<DeviceRange> {
        loop {
            match self.entries.next()? {
                Entry::All { dte_setting } => {
                    return Some(DeviceRange {
                        first: 0,
                        last: u16::MAX,
                        alias: None,
                        dte_setting,
                    });
                }
                Entry::Select {
                    device_id,
                    alias,
                    dte_setting,
                } => {
                    return Some(DeviceRange {
                        first: device_id,
                        last: device_id,
                        alias,
                        dte_setting,
                    });
                }
                Entry::Start {
                    device_id,
                    alias,
                    dte_setting,
                } => {
                    if let Some(Entry::End { device_id: last }) = self.entries.next() {
                        return Some(DeviceRange {
                            first: device_id,
                            last,
                            alias,
                            dte_setting,
                        });
                    }
                }
                Entry::End { .. } | Entry::Special(_) | Entry::Reserved => {}
            }
        }
    }
}

/// One `IVHD` block: an AMD-Vi unit and the devices it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ivhd<'a> {
    /// Block type: [`TYPE_IVHD_10`], [`TYPE_IVHD_11`] or [`TYPE_IVHD_40`].
    pub kind: u8,
    pub flags: u8,
    /// The unit's own PCI function, as `bus << 8 | device << 3 | function`.
    pub device_id: u16,
    /// Where the unit's capability block is in that function's configuration space.
    pub capability_offset: u16,
    /// Physical address of the unit's registers.
    pub base_address: u64,
    pub pci_segment_group: u16,
    /// Type `10h`: the feature reporting field. Types `11h` and `40h`: the
    /// image of the unit's Extended Feature Register.
    features: u64,
    devices: &'a [u8],
}

/// The feature reporting field's counts of performance counter banks and
/// of counters in a bank (`PNBanks`, `PNCounters`).
const FEATURES_COUNTERS: u64 = 0x3FF << 13;
/// `PCSup` of the Extended Feature Register: performance counters.
const EFR_PC_SUP: u64 = 1 << 9;

impl<'a> Ivhd<'a> {
    /// How much physical address space the unit's registers take: 512 KiB
    /// for a unit with performance counters, 16 KiB for one without. A
    /// type `10h` block says so by its counts, which mean something only
    /// when the table has `efr_supported`; the other types by the register
    /// image they carry.
    pub const fn register_block_bytes(&self, efr_supported: bool) -> u64 {
        let counters = match self.kind {
            TYPE_IVHD_10 => efr_supported && (self.features & FEATURES_COUNTERS) != 0,
            _ => (self.features & EFR_PC_SUP) != 0,
        };
        if counters { 0x8_0000 } else { 0x4000 }
    }

    /// Which of two blocks for one unit to believe: the specification has
    /// type `11h` supersede `10h`, and `40h` is `11h` with more device
    /// entry types.
    const fn precedence(&self) -> u8 {
        match self.kind {
            TYPE_IVHD_40 => 2,
            TYPE_IVHD_11 => 1,
            _ => 0,
        }
    }

    /// The ranges of devices this unit serves, in table order.
    pub fn ranges(&self) -> DeviceRanges<'a> {
        DeviceRanges {
            entries: Entries { rest: self.devices },
        }
    }

    /// The sources of interrupts this unit serves that are not PCI functions.
    pub fn special_devices(&self) -> impl Iterator<Item = SpecialDevice> + 'a {
        Entries { rest: self.devices }.filter_map(|entry| match entry {
            Entry::Special(special) => Some(special),
            _ => None,
        })
    }

    /// The range that describes `device_id`: the narrowest one holding it,
    /// so an entry for one device or a few overrides one for all.
    #[cfg(test)]
    pub fn range_of(&self, device_id: u16) -> Option<DeviceRange> {
        self.ranges()
            .filter(|range| range.contains(device_id))
            .min_by_key(|range| range.last.abs_diff(range.first))
    }

    /// The highest identifier a request this unit serves can carry, which
    /// is how long its device table has to be. `None` if it serves nothing.
    pub fn max_source_id(&self) -> Option<u16> {
        let ranges = self.ranges().map(|range| {
            range
                .alias
                .map_or(range.last, |alias| alias.max(range.last))
        });
        let specials = self.special_devices().map(|special| special.device_id);
        ranges.chain(specials).max()
    }
}

/// One `IVMD` block: memory firmware describes for one device, some, or all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ivmd {
    /// [`TYPE_IVMD_ALL`], [`TYPE_IVMD_SPECIFIED`] or [`TYPE_IVMD_RANGE`].
    pub kind: u8,
    pub flags: u8,
    pub pci_segment_group: u16,
    /// The devices it is for, inclusive: every one for [`TYPE_IVMD_ALL`].
    pub first_device_id: u16,
    pub last_device_id: u16,
    pub start_address: u64,
    /// Inclusive last address.
    pub limit: u64,
}

impl Ivmd {
    /// True if the devices must see this memory at its own address: a
    /// unity mapping, or the older exclusion range, which is left
    /// untranslated and so amounts to the same.
    pub const fn identity_mapped(&self) -> bool {
        (self.flags & IVMD_FLAG_EXCLUSION) != 0
            || ((self.flags & IVMD_FLAG_UNITY) != 0
                && (self.flags & (IVMD_FLAG_IR | IVMD_FLAG_IW)) != 0)
    }
}

/// A validated `IVRS`.
#[derive(Debug, Clone, Copy)]
pub struct Ivrs<'a> {
    iv_info: u32,
    blocks: &'a [u8],
}

const fn ivhd_header_len(kind: u8) -> Option<usize> {
    match kind {
        TYPE_IVHD_10 => Some(IVHD_10_HEADER),
        TYPE_IVHD_11 | TYPE_IVHD_40 => Some(IVHD_EFR_HEADER),
        _ => None,
    }
}

fn decode_ivhd(kind: u8, block: &[u8]) -> Option<Ivhd<'_>> {
    let header = ivhd_header_len(kind)?;
    Some(Ivhd {
        kind,
        flags: *block.get(1)?,
        device_id: u16_at(block, 4)?,
        capability_offset: u16_at(block, 6)?,
        base_address: u64_at(block, 8)?,
        pci_segment_group: u16_at(block, 16)?,
        features: match kind {
            TYPE_IVHD_10 => u64::from(u32_at(block, 20)?),
            _ => u64_at(block, 24)?,
        },
        devices: block.get(header..)?,
    })
}

/// `segment` is that of the `IVHD` the block follows.
fn decode_ivmd(kind: u8, block: &[u8], segment: u16) -> Option<Ivmd> {
    let device_id = u16_at(block, 4)?;
    let (pci_segment_group, first_device_id, last_device_id) = match kind {
        TYPE_IVMD_ALL => (segment, 0, u16::MAX),
        TYPE_IVMD_SPECIFIED => (u16_at(block, 8)?, device_id, device_id),
        TYPE_IVMD_RANGE => (u16_at(block, 8)?, device_id, u16_at(block, 6)?),
        _ => return None,
    };
    let start_address = u64_at(block, 16)?;
    let limit = start_address.checked_add(u64_at(block, 24)?.checked_sub(1)?)?;
    (first_device_id <= last_device_id).then_some(Ivmd {
        kind,
        flags: *block.get(1)?,
        pci_segment_group,
        first_device_id,
        last_device_id,
        start_address,
        limit,
    })
}

#[derive(Clone, Copy)]
struct Blocks<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Blocks<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let kind = *self.rest.first()?;
        let len = usize::from(u16_at(self.rest, 2)?);
        let block = self.rest.get(..len)?;
        self.rest = self.rest.get(len..)?;
        Some((kind, block))
    }
}

/// Parse and validate an `IVRS`. `None` if the header, a block or a device
/// entry is malformed.
pub fn parse_ivrs(table: &[u8]) -> Option<Ivrs<'_>> {
    if table.get(0..4)? != b"IVRS" {
        return None;
    }
    let declared = usize::try_from(u32_at(table, 4)?).ok()?;
    let iv_info = u32_at(table, 36)?;
    let blocks = table.get(IVRS_HEADER..declared)?;

    let mut rest = blocks;
    while !rest.is_empty() {
        let kind = *rest.first()?;
        let len = usize::from(u16_at(rest, 2)?);
        // A block shorter than its own type and length could never be stepped over.
        if len < 4 {
            return None;
        }
        let block = rest.get(..len)?;
        match kind {
            TYPE_IVHD_10 | TYPE_IVHD_11 | TYPE_IVHD_40 => {
                let ivhd = decode_ivhd(kind, block)?;
                if ivhd.base_address == 0 || (ivhd.base_address & 0xFFF) != 0 {
                    return None;
                }
                if !entries_valid(ivhd.devices) {
                    return None;
                }
            }
            TYPE_IVMD_ALL | TYPE_IVMD_SPECIFIED | TYPE_IVMD_RANGE => {
                decode_ivmd(kind, block, 0)?;
            }
            _ => {}
        }
        rest = rest.get(len..)?;
    }
    Some(Ivrs { iv_info, blocks })
}

impl<'a> Ivrs<'a> {
    /// True if the units have an Extended Feature Register to read.
    pub const fn efr_supported(&self) -> bool {
        (self.iv_info & IVINFO_EFR_SUP) != 0
    }

    fn ivhds(&self) -> impl Iterator<Item = Ivhd<'a>> + 'a {
        Blocks { rest: self.blocks }.filter_map(|(kind, block)| decode_ivhd(kind, block))
    }

    /// Whether a unit's special-device entry names the I/O APIC with `id`,
    /// and so the source its interrupts carry. Remapping the interrupts of
    /// an I/O APIC the table does not name is not possible: there is no
    /// device table entry to hang its interrupt table on.
    pub fn names_io_apic(&self, id: u8) -> bool {
        self.units().any(|ivhd| {
            ivhd.special_devices()
                .any(|special| special.variety == SPECIAL_IOAPIC && special.handle == id)
        })
    }

    /// The units, one `IVHD` each. Firmware may describe a unit by several
    /// blocks of different types; the one of highest precedence is given,
    /// the first of them if there are equals.
    pub fn units(&self) -> impl Iterator<Item = Ivhd<'a>> + 'a {
        let all = *self;
        self.ivhds().enumerate().filter_map(move |(index, ivhd)| {
            let superseded = all.ivhds().enumerate().any(|(other_index, other)| {
                other.pci_segment_group == ivhd.pci_segment_group
                    && other.base_address == ivhd.base_address
                    && (other.precedence() > ivhd.precedence()
                        || (other.precedence() == ivhd.precedence() && other_index < index))
            });
            (!superseded).then_some(ivhd)
        })
    }

    /// The memory blocks firmware describes.
    pub fn ivmds(&self) -> impl Iterator<Item = Ivmd> + 'a {
        let mut segment = 0u16;
        Blocks { rest: self.blocks }.filter_map(move |(kind, block)| {
            if let Some(ivhd) = decode_ivhd(kind, block) {
                segment = ivhd.pci_segment_group;
            }
            decode_ivmd(kind, block, segment)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IVMD_LEN: usize = 32;

    fn build_ivrs(iv_info: u32, blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut t = vec![0u8; IVRS_HEADER];
        t[0..4].copy_from_slice(b"IVRS");
        t[36..40].copy_from_slice(&iv_info.to_le_bytes());
        for b in blocks {
            t.extend_from_slice(b);
        }
        let len = t.len() as u32;
        t[4..8].copy_from_slice(&len.to_le_bytes());
        t
    }

    fn ivhd(kind: u8, flags: u8, dev_id: u16, base: u64, seg: u16, devs: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0u8; if kind == TYPE_IVHD_10 { 24 } else { 40 }];
        b[0] = kind;
        b[1] = flags;
        b[4..6].copy_from_slice(&dev_id.to_le_bytes());
        b[6..8].copy_from_slice(&0x40u16.to_le_bytes());
        b[8..16].copy_from_slice(&base.to_le_bytes());
        b[16..18].copy_from_slice(&seg.to_le_bytes());
        for d in devs {
            b.extend_from_slice(d);
        }
        let len = b.len() as u16;
        b[2..4].copy_from_slice(&len.to_le_bytes());
        b
    }

    fn ivmd(kind: u8, flags: u8, dev_id: u16, aux: u16, seg: u16, start: u64, len: u64) -> Vec<u8> {
        let mut b = vec![0u8; IVMD_LEN];
        b[0] = kind;
        b[1] = flags;
        b[2..4].copy_from_slice(&(IVMD_LEN as u16).to_le_bytes());
        b[4..6].copy_from_slice(&dev_id.to_le_bytes());
        b[6..8].copy_from_slice(&aux.to_le_bytes());
        b[8..10].copy_from_slice(&seg.to_le_bytes());
        b[16..24].copy_from_slice(&start.to_le_bytes());
        b[24..32].copy_from_slice(&len.to_le_bytes());
        b
    }

    fn dev4(kind: u8, dev_id: u16, dte: u8) -> Vec<u8> {
        let [lo, hi] = dev_id.to_le_bytes();
        vec![kind, lo, hi, dte]
    }

    fn dev_alias(kind: u8, dev_id: u16, alias: u16, dte: u8) -> Vec<u8> {
        let [d0, d1] = dev_id.to_le_bytes();
        let [a0, a1] = alias.to_le_bytes();
        vec![kind, d0, d1, dte, 0, a0, a1, 0]
    }

    fn dev_special(handle: u8, dev_id: u16, variety: u8, dte: u8) -> Vec<u8> {
        let [d0, d1] = dev_id.to_le_bytes();
        vec![DEV_SPECIAL, 0, 0, dte, handle, d0, d1, variety]
    }

    fn dev_acpi_hid(dev_id: u16, uid: &[u8]) -> Vec<u8> {
        let [d0, d1] = dev_id.to_le_bytes();
        let mut v = vec![DEV_ACPI_HID, d0, d1, 0];
        v.extend_from_slice(b"AMDI0020");
        v.extend_from_slice(b"PNP0C02\0");
        v.push(2);
        v.push(uid.len() as u8);
        v.extend_from_slice(uid);
        v
    }

    /// The `IVRS` QEMU 8.2's `amd-iommu` device gives a q35 machine with an
    /// NVMe controller at 00:03.0, byte for byte.
    const QEMU_Q35: [u8; 108] = [
        0x49, 0x56, 0x52, 0x53, 0x6c, 0x00, 0x00, 0x00, 0x01, 0x21, 0x42, 0x4f, 0x43, 0x48, 0x53,
        0x20, 0x42, 0x58, 0x50, 0x43, 0x20, 0x20, 0x20, 0x20, 0x01, 0x00, 0x00, 0x00, 0x42, 0x58,
        0x50, 0x43, 0x01, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x10, 0xd1, 0x3c, 0x00, 0x10, 0x00, 0x40, 0x00, 0x00, 0x00, 0xd8, 0xfe,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x44, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x00, 0x02, 0x08, 0x00, 0x00, 0x02, 0x10, 0x00, 0x00, 0x02, 0x18, 0x00, 0x00, 0x02, 0xf8,
        0x00, 0x00, 0x02, 0xfa, 0x00, 0x00, 0x02, 0xfb, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x00,
        0xa0, 0x00, 0x01,
    ];

    #[test]
    fn a_unit_with_performance_counters_has_the_larger_register_block() {
        let unit = |iv_info: u32, mut block: Vec<u8>, at: usize, field: &[u8]| {
            block[at..at + field.len()].copy_from_slice(field);
            let raw = build_ivrs(iv_info, &[block]);
            let ivrs = parse_ivrs(&raw).expect("valid IVRS");
            let ivhd = ivrs.units().next().expect("one unit");
            ivhd.register_block_bytes(ivrs.efr_supported())
        };
        let legacy = || ivhd(TYPE_IVHD_10, 0, 0x0002, 0xFEB8_0000, 0, &[]);
        let full = || ivhd(TYPE_IVHD_11, 0, 0x0002, 0xFEB8_0000, 0, &[]);
        // Type 10h says it by its counts of counter banks and counters.
        let banks = (2u32 << 17).to_le_bytes();
        let counters = (4u32 << 13).to_le_bytes();
        assert_eq!(unit(IVINFO_EFR_SUP, legacy(), 20, &[0; 4]), 0x4000);
        assert_eq!(unit(IVINFO_EFR_SUP, legacy(), 20, &banks), 0x8_0000);
        assert_eq!(unit(IVINFO_EFR_SUP, legacy(), 20, &counters), 0x8_0000);
        // Without the extended feature register the field is reserved.
        assert_eq!(unit(0, legacy(), 20, &banks), 0x4000);
        // Type 11h carries the register itself: PCSup is bit 9.
        assert_eq!(unit(IVINFO_EFR_SUP, full(), 24, &[0; 8]), 0x4000);
        assert_eq!(
            unit(IVINFO_EFR_SUP, full(), 24, &(1u64 << 9).to_le_bytes()),
            0x8_0000
        );
        // QEMU's unit has no counters.
        let ivrs = parse_ivrs(&QEMU_Q35).expect("valid IVRS");
        let qemu = ivrs.units().next().expect("one unit");
        assert_eq!(qemu.register_block_bytes(ivrs.efr_supported()), 0x4000);
    }

    #[test]
    fn says_which_io_apics_the_table_names() {
        // QEMU names its one I/O APIC, id 0, as a special device.
        let ivrs = parse_ivrs(&QEMU_Q35).expect("valid IVRS");
        assert!(ivrs.names_io_apic(0));
        assert!(!ivrs.names_io_apic(1));
    }

    #[test]
    fn reads_the_table_qemu_gives() {
        let ivrs = parse_ivrs(&QEMU_Q35).expect("valid IVRS");
        assert!(!ivrs.efr_supported());
        let units: Vec<_> = ivrs.units().collect();
        assert_eq!(units.len(), 1);
        let unit = units[0];
        assert_eq!(unit.kind, TYPE_IVHD_10);
        assert_eq!(unit.device_id, 0x0010);
        assert_eq!(unit.capability_offset, 0x40);
        assert_eq!(unit.base_address, 0xFED8_0000);
        assert_eq!(unit.pci_segment_group, 0);
        assert_eq!(unit.flags & IVHD_FLAG_COHERENT, 0);
        assert_eq!(unit.flags & IVHD_FLAG_HT_TUN_EN, IVHD_FLAG_HT_TUN_EN);

        // Seven functions, each selected alone; nothing else is served.
        let served: Vec<u16> = unit.ranges().map(|r| r.first).collect();
        assert_eq!(served, [0x00, 0x08, 0x10, 0x18, 0xF8, 0xFA, 0xFB]);
        assert!(
            unit.ranges()
                .all(|r| r.first == r.last && r.alias.is_none())
        );
        assert_eq!(unit.range_of(0x18).map(|r| r.source_id(0x18)), Some(0x18));
        assert!(unit.range_of(0x19).is_none());

        // The I/O APIC's interrupts arrive as from 00:14.0.
        let specials: Vec<_> = unit.special_devices().collect();
        assert_eq!(
            specials,
            [SpecialDevice {
                handle: 0,
                device_id: 0x00A0,
                variety: SPECIAL_IOAPIC,
                dte_setting: 0,
            }]
        );
        assert_eq!(unit.max_source_id(), Some(0x00FB));
        assert_eq!(ivrs.ivmds().count(), 0);
    }

    #[test]
    fn a_source_s_setting_is_what_every_entry_naming_it_lets_through() {
        let range = |first, last, alias, dte_setting| DeviceRange {
            first,
            last,
            alias,
            dte_setting,
        };
        let ioapic = SpecialDevice {
            handle: 0x21,
            device_id: 0x00A0,
            variety: SPECIAL_IOAPIC,
            dte_setting: 0xD7,
        };
        // The layout the specification's example gives: one range over
        // every device, and the I/O APIC as a special device inside it.
        let ranges = [range(0x0008, 0xFFFE, None, 0x00)];
        assert_eq!(dte_setting_for(&ranges, &[ioapic], 0x00A0), 0xD7);
        assert_eq!(dte_setting_for(&ranges, &[ioapic], 0x00A1), 0x00);
        // As a device, the narrowest range that describes the source decides.
        let ranges = [
            range(0x0000, 0xFFFF, None, 0xC0),
            range(0x0010, 0x0010, None, 0x01),
        ];
        assert_eq!(dte_setting_for(&ranges, &[], 0x0010), 0x01);
        assert_eq!(dte_setting_for(&ranges, &[], 0x0011), 0xC0);
        // Devices that arrive under another source bring their setting to
        // its entry, and leave their own unused entry alone.
        let ranges = [
            range(0x0000, 0x00FF, None, 0x00),
            range(0x0100, 0x01FF, Some(0x00A4), 0x02),
        ];
        assert_eq!(dte_setting_for(&ranges, &[], 0x00A4), 0x02);
        assert_eq!(dte_setting_for(&ranges, &[], 0x0100), 0x00);
        assert_eq!(dte_setting_for(&[], &[], 0x0001), 0x00);
    }

    #[test]
    fn device_entries_ranges_aliases_and_precedence() {
        let legacy = ivhd(
            TYPE_IVHD_10,
            0,
            0x0002,
            0xFED8_0000,
            0,
            &[dev4(DEV_ALL, 0, 0)],
        );
        let full = ivhd(
            TYPE_IVHD_40,
            IVHD_FLAG_COHERENT,
            0x0002,
            0xFED8_0000,
            0,
            &[
                dev4(0x00, 0, 0),
                dev4(DEV_START_OF_RANGE, 0x0000, 0x04),
                dev4(DEV_END_OF_RANGE, 0x00FF, 0),
                dev4(DEV_SELECT, 0x0010, 0x40),
                dev_alias(DEV_ALIAS_SELECT, 0x0108, 0x0100, 0),
                dev_alias(DEV_ALIAS_START_OF_RANGE, 0x0200, 0x0300, 0),
                dev4(DEV_END_OF_RANGE, 0x0207, 0),
                dev_alias(DEV_EXT_SELECT, 0x0400, 0, 0),
                dev_alias(0x44, 0, 0, 0),
                dev_special(2, 0x00A0, SPECIAL_IOAPIC, 0x02),
                dev_special(0, 0x00A1, SPECIAL_HPET, 0),
                dev_acpi_hid(0x0500, b"0"),
            ],
        );
        let other = ivhd(
            TYPE_IVHD_11,
            0,
            0x0010,
            0xFED9_0000,
            1,
            &[dev4(DEV_ALL, 0, 0)],
        );
        let raw = build_ivrs(IVINFO_EFR_SUP, &[legacy, full, other]);
        let ivrs = parse_ivrs(&raw).expect("valid IVRS");
        assert!(ivrs.efr_supported());

        // Two units; the type 40h block supersedes the 10h one for the first.
        let units: Vec<_> = ivrs.units().collect();
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].kind, TYPE_IVHD_40);
        assert_eq!(units[1].kind, TYPE_IVHD_11);
        assert_eq!(units[1].pci_segment_group, 1);
        assert_eq!(units[1].max_source_id(), Some(u16::MAX));

        let unit = units[0];
        // The narrowest entry describes a device.
        assert_eq!(unit.range_of(0x0020).map(|r| r.dte_setting), Some(0x04));
        assert_eq!(unit.range_of(0x0010).map(|r| r.dte_setting), Some(0x40));
        // Aliases: one device, then a range that shares one source.
        assert_eq!(
            unit.range_of(0x0108).map(|r| r.source_id(0x0108)),
            Some(0x0100)
        );
        assert_eq!(
            unit.range_of(0x0205).map(|r| r.source_id(0x0205)),
            Some(0x0300)
        );
        assert!(unit.range_of(0x0208).is_none());
        // An extended select and an ACPI-named device are single devices.
        assert_eq!(unit.range_of(0x0400).map(|r| r.first), Some(0x0400));
        assert_eq!(unit.range_of(0x0500).map(|r| r.last), Some(0x0500));
        assert!(unit.range_of(0x0600).is_none());
        // The highest source is the ACPI-named device, above the alias.
        assert_eq!(unit.max_source_id(), Some(0x0500));

        let specials: Vec<_> = unit.special_devices().collect();
        assert_eq!(specials.len(), 2);
        assert_eq!(specials[0].handle, 2);
        assert_eq!(specials[0].device_id, 0x00A0);
        assert_eq!(specials[0].dte_setting, 0x02);
        assert_eq!(specials[1].variety, SPECIAL_HPET);
    }

    #[test]
    fn memory_blocks_take_their_segment_and_devices() {
        let rw = IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW;
        let raw = build_ivrs(
            0,
            &[
                ivhd(TYPE_IVHD_10, 0, 2, 0xFED8_0000, 3, &[dev4(DEV_ALL, 0, 0)]),
                ivmd(TYPE_IVMD_ALL, rw, 0x1234, 0x5678, 9, 0x000E_0000, 0x1_0000),
                ivmd(
                    TYPE_IVMD_SPECIFIED,
                    rw,
                    0x0020,
                    0x5678,
                    0,
                    0x10_0000,
                    0x2000,
                ),
                ivmd(
                    TYPE_IVMD_RANGE,
                    IVMD_FLAG_EXCLUSION,
                    0x0100,
                    0x01FF,
                    1,
                    0x20_0000,
                    1,
                ),
                ivmd(TYPE_IVMD_ALL, IVMD_FLAG_UNITY, 0, 0, 0, 0x30_0000, 0x1000),
                ivmd(TYPE_IVMD_ALL, IVMD_FLAG_IR, 0, 0, 0, 0x40_0000, 0x1000),
            ],
        );
        let blocks: Vec<_> = parse_ivrs(&raw).expect("valid IVRS").ivmds().collect();
        assert_eq!(blocks.len(), 5);

        // For all devices: of the segment of the IVHD before it, whatever
        // its own reserved fields hold.
        assert_eq!(blocks[0].pci_segment_group, 3);
        assert_eq!(
            (blocks[0].first_device_id, blocks[0].last_device_id),
            (0, u16::MAX)
        );
        assert_eq!(blocks[0].limit, 0x000E_FFFF);
        assert!(blocks[0].identity_mapped());

        assert_eq!(blocks[1].pci_segment_group, 0);
        assert_eq!(
            (blocks[1].first_device_id, blocks[1].last_device_id),
            (0x0020, 0x0020)
        );

        assert_eq!(blocks[2].pci_segment_group, 1);
        assert_eq!(
            (blocks[2].first_device_id, blocks[2].last_device_id),
            (0x0100, 0x01FF)
        );
        assert_eq!(blocks[2].limit, 0x20_0000);
        assert!(blocks[2].identity_mapped());

        // Unity with neither permission, and a block that is not unity,
        // ask for no mapping.
        assert!(!blocks[3].identity_mapped());
        assert!(!blocks[4].identity_mapped());
    }

    #[test]
    fn rejects_malformed_tables() {
        let one =
            |devs: &[Vec<u8>]| build_ivrs(0, &[ivhd(TYPE_IVHD_10, 0, 0, 0xFED8_0000, 0, devs)]);
        assert!(parse_ivrs(&one(&[dev4(DEV_SELECT, 1, 0)])).is_some());

        // A register base that is absent or not page aligned.
        for base in [0, 0xFED8_0001] {
            assert!(
                parse_ivrs(&build_ivrs(0, &[ivhd(TYPE_IVHD_10, 0, 0, base, 0, &[])])).is_none()
            );
        }
        // Ranges: unterminated, not terminated at once, ended unopened, inverted.
        assert!(parse_ivrs(&one(&[dev4(DEV_START_OF_RANGE, 0x10, 0)])).is_none());
        assert!(
            parse_ivrs(&one(&[
                dev4(DEV_START_OF_RANGE, 0x10, 0),
                dev4(DEV_SELECT, 0x11, 0),
                dev4(DEV_END_OF_RANGE, 0x20, 0),
            ]))
            .is_none()
        );
        assert!(parse_ivrs(&one(&[dev4(DEV_END_OF_RANGE, 0x10, 0)])).is_none());
        assert!(
            parse_ivrs(&one(&[
                dev4(DEV_START_OF_RANGE, 0x20, 0),
                dev4(DEV_END_OF_RANGE, 0x10, 0),
            ]))
            .is_none()
        );
        // A variable-length entry of no defined type, and a truncated one.
        assert!(parse_ivrs(&one(&[vec![0x80; 16]])).is_none());
        let mut cut = dev_acpi_hid(0x0100, b"12");
        cut.pop();
        assert!(parse_ivrs(&one(&[cut])).is_none());
        // An 8-byte entry with only 4 bytes left.
        assert!(parse_ivrs(&one(&[dev4(DEV_ALIAS_SELECT, 1, 0)])).is_none());

        // Memory blocks: empty, wrapping, an inverted device range, too short.
        let mem = |b: Vec<u8>| build_ivrs(0, &[b]);
        assert!(parse_ivrs(&mem(ivmd(TYPE_IVMD_ALL, 1, 0, 0, 0, 0x1000, 0x1000))).is_some());
        assert!(parse_ivrs(&mem(ivmd(TYPE_IVMD_ALL, 1, 0, 0, 0, 0x1000, 0))).is_none());
        assert!(parse_ivrs(&mem(ivmd(TYPE_IVMD_ALL, 1, 0, 0, 0, u64::MAX, 2))).is_none());
        assert!(
            parse_ivrs(&mem(ivmd(
                TYPE_IVMD_RANGE,
                1,
                0x30,
                0x10,
                0,
                0x1000,
                0x1000
            )))
            .is_none()
        );
        let mut short = ivmd(TYPE_IVMD_ALL, 1, 0, 0, 0, 0x1000, 0x1000);
        short.truncate(24);
        short[2] = 24;
        assert!(parse_ivrs(&mem(short)).is_none());

        // A block that claims no length cannot be stepped over.
        let mut zero = build_ivrs(0, &[vec![0x7F, 0, 0, 0]]);
        assert!(parse_ivrs(&zero).is_none());
        // An unknown block type with a length is skipped.
        zero[IVRS_HEADER + 2] = 4;
        assert!(parse_ivrs(&zero).is_some());
    }

    #[test]
    fn truncation_and_corruption_never_panic() {
        let base = build_ivrs(
            IVINFO_EFR_SUP,
            &[
                ivhd(
                    TYPE_IVHD_40,
                    IVHD_FLAG_COHERENT,
                    0x0002,
                    0xFED8_0000,
                    0,
                    &[
                        dev4(DEV_START_OF_RANGE, 0x0000, 0),
                        dev4(DEV_END_OF_RANGE, 0x00FF, 0),
                        dev_alias(DEV_ALIAS_SELECT, 0x0108, 0x0100, 0),
                        dev_special(0, 0x00A0, SPECIAL_IOAPIC, 0),
                        dev_acpi_hid(0x0100, b"1"),
                    ],
                ),
                ivmd(TYPE_IVMD_RANGE, 7, 0x0010, 0x0020, 0, 0x1000, 0x2000),
            ],
        );
        assert!(parse_ivrs(&base).is_some());
        for cut in 0..base.len() {
            assert!(parse_ivrs(&base[..cut]).is_none());
        }
        for i in 0..base.len() {
            for delta in [0x01u8, 0x80, 0xFF] {
                let mut mutated = base.clone();
                mutated[i] ^= delta;
                if let Some(parsed) = parse_ivrs(&mutated) {
                    for unit in parsed.units() {
                        let _ = unit.ranges().count();
                        let _ = unit.special_devices().count();
                        let _ = unit.range_of(0x0020);
                        let _ = unit.max_source_id();
                    }
                    let _ = parsed.ivmds().count();
                }
            }
        }
    }
}
