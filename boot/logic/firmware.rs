//! What the loader works out from firmware's tables: the memory map, device
//! paths, directory entries and the clock.

use alloc::vec::Vec;
use nk_lib::bootinfo::{SystemPartition, regions};

/// A calendar date and time (UTC, Gregorian) as Windows counts time:
/// 100 ns units since 1601-01-01. `None` for a date that does not exist
/// or lies before 1601.
pub const fn windows_time(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<u64> {
    const DAYS: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    if year < 1601 || month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let in_month = DAYS[month as usize - 1] + (leap && month == 2) as u32;
    if day < 1 || day > in_month {
        return None;
    }
    // Days in the whole years since 1601, then in this year's whole months.
    let y = (year - 1601) as u64;
    let mut days = y * 365 + y / 4 - y / 100 + y / 400;
    let mut m = 0;
    while m < month as usize - 1 {
        days += (DAYS[m] + (leap && m == 1) as u32) as u64;
        m += 1;
    }
    days += (day - 1) as u64;
    let Some(days_secs) = days.checked_mul(86_400) else {
        return None;
    };
    let Some(seconds) = days_secs.checked_add((hour * 3600 + minute * 60 + second) as u64) else {
        return None;
    };
    seconds.checked_mul(10_000_000)
}

/// Walk a serialized UEFI `EFI_DEVICE_PATH_PROTOCOL` byte stream and extract
/// the first Media Hard Drive node (`type = 4`, `subtype = 1`, `len >= 42`).
pub fn parse_hd_device_path(path: &[u8]) -> Option<SystemPartition> {
    let mut at = 0usize;
    while at + 4 <= path.len() {
        let kind = path[at];
        let sub = path[at + 1];
        let len = u16::from_le_bytes([path[at + 2], path[at + 3]]) as usize;
        if len < 4 || at + len > path.len() {
            return None;
        }
        // End of Hardware Device Path (Entire Device Path).
        if kind == 0x7F && sub == 0xFF {
            return None;
        }
        if kind == 4 && sub == 1 && len >= 42 {
            let number = u32::from_le_bytes(path[at + 4..at + 8].try_into().ok()?);
            let start_lba = u64::from_le_bytes(path[at + 8..at + 16].try_into().ok()?);
            let mut sig = [0u8; 16];
            sig.copy_from_slice(&path[at + 24..at + 40]);
            let sig_type = path[at + 41];
            if matches!(
                sig_type,
                SystemPartition::SIG_MBR | SystemPartition::SIG_GPT
            ) {
                return Some(SystemPartition {
                    sig_type,
                    _pad: [0; 3],
                    number,
                    start_lba,
                    sig,
                });
            }
        }
        at += len;
    }
    None
}

/// Where direct-mapped memory ends: the highest address of any cacheable RAM
/// or firmware-reserved memory region (excludes device MMIO). Zero for a map
/// with no such regions.
#[cfg(test)]
pub fn ram_top(map: &[u8], desc_size: usize) -> u64 {
    regions(map, desc_size)
        .filter(|r| r.pages != 0 && (r.is_ram() || r.is_firmware_mem()))
        .map(|r| r.end())
        .max()
        .unwrap_or(0)
}

/// Classification of a physical address range (e.g., a 2 MiB direct-map block)
/// against the UEFI memory map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockRam {
    /// Every byte of `[start, start + len)` is covered by cacheable RAM
    /// regions.
    AllRam,
    /// Every byte of `[start, start + len)` is covered by firmware-reserved
    /// memory (`EFI_RESERVED`, `EFI_ACPI_NVS`, `EFI_PAL_CODE`), with no
    /// cacheable RAM or MMIO/holes.
    AllFirmwareMem,
    /// Neither cacheable RAM nor firmware-reserved memory overlaps
    /// `[start, start + len)`.
    NoRam,
    /// Mixed cacheable RAM, firmware-reserved memory, or non-RAM bytes lie in
    /// the block; callers must map at 4 KiB granularity.
    Mixed,
}

/// Whether any of the `len` bytes at `start` are cacheable RAM.
#[cfg(test)]
pub fn has_ram(map: &[u8], desc_size: usize, start: u64, len: u64) -> bool {
    regions(map, desc_size).any(|r| r.is_ram() && r.overlaps(start, len))
}

/// Whether any of the `len` bytes at `start` are firmware-reserved memory
/// (`EFI_RESERVED`, `EFI_ACPI_NVS`, `EFI_PAL_CODE`).
#[cfg(test)]
pub fn has_firmware_mem(map: &[u8], desc_size: usize, start: u64, len: u64) -> bool {
    regions(map, desc_size).any(|r| r.is_firmware_mem() && r.overlaps(start, len))
}

/// Classify a single 4 KiB page with conservative precedence for overlapping
/// firmware descriptors: any non-RAM, non-firmware-mem (MMIO/unusable) overlap
/// yields `NoRam` (`Prot::DEVICE`), else any firmware-reserved overlap yields
/// `AllFirmwareMem` (`Prot::WC`), else any RAM overlap yields `AllRam`
/// (`Prot::RW`), else `NoRam` (`Prot::DEVICE`).
#[cfg(test)]
pub fn page_ram_kind(map: &[u8], desc_size: usize, page: u64) -> BlockRam {
    let mut saw_ram = false;
    let mut saw_fw = false;
    for r in regions(map, desc_size) {
        if !r.overlaps(page, 4096) {
            continue;
        }
        if r.is_ram() {
            saw_ram = true;
        } else if r.is_firmware_mem() {
            saw_fw = true;
        } else {
            return BlockRam::NoRam;
        }
    }
    if saw_fw {
        BlockRam::AllFirmwareMem
    } else if saw_ram {
        BlockRam::AllRam
    } else {
        BlockRam::NoRam
    }
}

/// Classify `[start, start + len)` as all cacheable RAM, all firmware-reserved
/// memory, pure non-memory (MMIO/holes), or mixed (requiring 4 KiB page
/// splitting in the direct map).
#[cfg(test)]
pub fn block_ram_kind(map: &[u8], desc_size: usize, start: u64, len: u64) -> BlockRam {
    let Some(end) = start.checked_add(len) else {
        return BlockRam::NoRam;
    };
    // If any non-RAM descriptor overlaps `[start, end)`, never map the whole
    // block as cacheable `AllRam` even if buggy firmware also lists a RAM
    // descriptor covering the same physical range.
    let has_non_ram = regions(map, desc_size).any(|r| !r.is_ram() && r.overlaps(start, len));
    if !has_ram(map, desc_size, start, len) {
        if !has_firmware_mem(map, desc_size, start, len) {
            return BlockRam::NoRam;
        }
        let has_device = regions(map, desc_size)
            .any(|r| !r.is_ram() && !r.is_firmware_mem() && r.overlaps(start, len));
        if has_device {
            return BlockRam::Mixed;
        }
        let mut at = start;
        while at < end {
            match regions(map, desc_size).find(|r| r.is_firmware_mem() && r.contains(at, 1)) {
                Some(r) => at = r.end().min(end),
                None => return BlockRam::Mixed,
            }
        }
        return BlockRam::AllFirmwareMem;
    }
    if has_non_ram {
        return BlockRam::Mixed;
    }
    let mut at = start;
    while at < end {
        match regions(map, desc_size).find(|r| r.is_ram() && r.contains(at, 1)) {
            Some(r) => at = r.end().min(end),
            None => return BlockRam::Mixed,
        }
    }
    BlockRam::AllRam
}

/// Pre-indexed, sorted, merged UEFI physical memory map built once in
/// `O(M log M)` so `ram_top`, `block_ram_kind`, and `page_ram_kind` run in
/// `O(log M)` instead of scanning every raw descriptor per block or page.
#[derive(Debug, Clone)]
pub struct RamMap {
    /// Sorted, merged cacheable RAM intervals `[start, end)`.
    ram: Vec<(u64, u64)>,
    /// Sorted, merged firmware-reserved memory intervals `[start, end)`.
    fw_mem: Vec<(u64, u64)>,
    /// Sorted, merged non-RAM, non-firmware (MMIO/unusable) intervals `[start, end)`.
    device: Vec<(u64, u64)>,
    /// Highest end address of any RAM or firmware-reserved region.
    top: u64,
}

impl RamMap {
    fn sort_and_merge(v: &mut Vec<(u64, u64)>) {
        if v.is_empty() {
            return;
        }
        v.sort_unstable_by_key(|&(s, _)| s);
        let mut out = 1usize;
        for i in 1..v.len() {
            let (s, e) = v[i];
            if s <= v[out - 1].1 {
                v[out - 1].1 = v[out - 1].1.max(e);
            } else {
                v[out] = (s, e);
                out += 1;
            }
        }
        v.truncate(out);
    }

    #[inline]
    fn overlaps_any(ranges: &[(u64, u64)], start: u64, end: u64) -> bool {
        let pos = ranges.partition_point(|&(_, r_end)| r_end <= start);
        pos < ranges.len() && ranges[pos].0 < end
    }

    #[inline]
    fn covers_all(ranges: &[(u64, u64)], start: u64, end: u64) -> bool {
        let pos = ranges.partition_point(|&(_, r_end)| r_end <= start);
        pos < ranges.len() && ranges[pos].0 <= start && end <= ranges[pos].1
    }

    /// Parse and index all descriptors in `map` once.
    pub fn from_uefi(map: &[u8], desc_size: usize) -> Self {
        let mut ram = Vec::new();
        let mut fw_mem = Vec::new();
        let mut device = Vec::new();
        for r in regions(map, desc_size) {
            if r.pages == 0 {
                continue;
            }
            let start = r.phys;
            let end = r.end();
            if end <= start {
                continue;
            }
            if r.is_ram() {
                ram.push((start, end));
            } else if r.is_firmware_mem() {
                fw_mem.push((start, end));
            } else {
                device.push((start, end));
            }
        }
        Self::sort_and_merge(&mut ram);
        Self::sort_and_merge(&mut fw_mem);
        Self::sort_and_merge(&mut device);
        let top = ram
            .last()
            .map_or(0, |&(_, e)| e)
            .max(fw_mem.last().map_or(0, |&(_, e)| e));
        Self {
            ram,
            fw_mem,
            device,
            top,
        }
    }

    /// Highest end address of any cacheable RAM or firmware-reserved region.
    #[inline]
    pub fn ram_top(&self) -> u64 {
        self.top
    }

    /// Classify a single 4 KiB page using the same conservative overlap
    /// precedence as [`page_ram_kind`].
    #[inline]
    pub fn page_ram_kind(&self, page: u64) -> BlockRam {
        let end = page.saturating_add(4096);
        if Self::overlaps_any(&self.device, page, end) {
            return BlockRam::NoRam;
        }
        if Self::overlaps_any(&self.fw_mem, page, end) {
            return BlockRam::AllFirmwareMem;
        }
        if Self::overlaps_any(&self.ram, page, end) {
            return BlockRam::AllRam;
        }
        BlockRam::NoRam
    }

    /// Classify `[start, start + len)` identically to [`block_ram_kind`].
    #[inline]
    pub fn block_ram_kind(&self, start: u64, len: u64) -> BlockRam {
        let Some(end) = start.checked_add(len) else {
            return BlockRam::NoRam;
        };
        let has_ram = len > 0 && Self::overlaps_any(&self.ram, start, end);
        let has_fw = len > 0 && Self::overlaps_any(&self.fw_mem, start, end);
        let has_dev = len > 0 && Self::overlaps_any(&self.device, start, end);
        if !has_ram {
            if !has_fw {
                return BlockRam::NoRam;
            }
            if has_dev {
                return BlockRam::Mixed;
            }
            if Self::covers_all(&self.fw_mem, start, end) {
                return BlockRam::AllFirmwareMem;
            }
            return BlockRam::Mixed;
        }
        if has_fw || has_dev {
            return BlockRam::Mixed;
        }
        if Self::covers_all(&self.ram, start, end) {
            BlockRam::AllRam
        } else {
            BlockRam::Mixed
        }
    }
}

/// Offsets in `EFI_FILE_INFO`, which a directory read returns.
const FILE_INFO_ATTRIBUTE: usize = 72;
const FILE_INFO_NAME: usize = 80;
/// `EFI_FILE_DIRECTORY`.
const FILE_DIRECTORY: u64 = 0x10;

/// Read one directory entry (`EFI_FILE_INFO`): copies its name into
/// `name` as ASCII, a `?` for each character that is not, cut short if
/// `name` is, and returns the name's length and whether the entry is a
/// directory. `None` if `info` is too short to be an entry.
pub fn directory_entry(info: &[u8], name: &mut [u8]) -> Option<(usize, bool)> {
    let attr = info.get(FILE_INFO_ATTRIBUTE..FILE_INFO_NAME)?;
    let attr = u64::from_le_bytes(attr.try_into().ok()?);
    let mut len = 0;
    for c in info[FILE_INFO_NAME..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
    {
        if c == 0 || len == name.len() {
            break;
        }
        name[len] = if c < 0x80 { c as u8 } else { b'?' };
        len += 1;
    }
    Some((len, attr & FILE_DIRECTORY != 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nk_lib::bootinfo::*;

    fn desc(kind: u32, phys: u64, pages: u64, attr: u64, size: usize) -> Vec<u8> {
        let mut d = vec![0xEE; size];
        d[..8].copy_from_slice(&u64::from(kind).to_le_bytes());
        d[8..16].copy_from_slice(&phys.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d[32..40].copy_from_slice(&attr.to_le_bytes());
        d
    }

    const MMIO_ATTR: u64 = EFI_ATTR_RUNTIME | 1;

    /// A machine: low RAM, a hole, more RAM, flash for runtime services,
    /// and RAM above 4 GiB.
    fn machine() -> Vec<u8> {
        let mut map = desc(EFI_CONVENTIONAL, 0, 0xA0, 0xF, 48);
        map.extend(desc(EFI_LOADER_CODE, 0x10_0000, 0x100, 0xF, 48));
        map.extend(desc(EFI_CONVENTIONAL, 0x20_0000, 0x7FE00, 0xF, 48));
        map.extend(desc(EFI_RUNTIME_CODE, 0x8000_0000, 0x10, MMIO_ATTR, 48));
        map.extend(desc(6, 0x8001_0000, 0x10, MMIO_ATTR, 48));
        map.extend(desc(EFI_MMIO, 0xFFC0_0000, 0x400, MMIO_ATTR, 48));
        map.extend(desc(EFI_CONVENTIONAL, 0x1_0000_0000, 0x4_0000, 0xF, 48));
        map
    }

    #[test]
    fn ram_ends_at_the_top_of_the_highest_ram_region() {
        assert_eq!(ram_top(&machine(), 48), 0x1_4000_0000);
        // Device registers above RAM do not count.
        let mut map = desc(EFI_CONVENTIONAL, 0x10_0000, 0x100, 0xF, 48);
        map.extend(desc(EFI_MMIO, 0xFEC0_0000, 1, MMIO_ATTR, 48));
        map.extend(desc(EFI_MMIO_PORT, 0xFFFF_0000, 1, MMIO_ATTR, 48));
        assert_eq!(ram_top(&map, 48), 0x20_0000);
        // The order of the map does not matter.
        let mut map = desc(EFI_CONVENTIONAL, 0x4000_0000, 0x100, 0xF, 48);
        map.extend(desc(EFI_CONVENTIONAL, 0x10_0000, 0x100, 0xF, 48));
        assert_eq!(ram_top(&map, 48), 0x4010_0000);
        assert_eq!(ram_top(&[], 48), 0);
        assert_eq!(ram_top(&desc(EFI_MMIO, 0x1000, 1, 0, 48), 48), 0);
    }

    #[test]
    fn a_block_has_ram_if_any_ram_region_reaches_into_it() {
        const BLOCK: u64 = 2 << 20;
        let map = machine();
        // Wholly RAM, and RAM only at its start (0 to 0xA0000).
        assert!(has_ram(&map, 48, 0x40_0000, BLOCK));
        assert!(has_ram(&map, 48, 0, BLOCK));
        // The hole between 2 GiB + 128 KiB and the flash.
        assert!(!has_ram(&map, 48, 0x9000_0000, BLOCK));
        // Device registers are not RAM.
        assert!(!has_ram(&map, 48, 0xFFC0_0000, BLOCK));
        assert!(!has_ram(&map, 48, 0xFFE0_0000, BLOCK));
        // Runtime services' memory is.
        assert!(has_ram(&map, 48, 0x8000_0000, BLOCK));
        // A region that ends exactly where the block begins, or begins
        // exactly where it ends, is not in it.
        let map = desc(EFI_CONVENTIONAL, 0x20_0000, 0x200, 0xF, 48);
        assert!(!has_ram(&map, 48, 0x40_0000, BLOCK));
        assert!(!has_ram(&map, 48, 0, BLOCK));
        assert!(has_ram(&map, 48, 0x20_0000, BLOCK));
        // One page of RAM at either end of a block is enough.
        let mut map = desc(EFI_CONVENTIONAL, 0x3F_F000, 1, 0xF, 48);
        map.extend(desc(EFI_CONVENTIONAL, 0x60_0000, 1, 0xF, 48));
        assert!(has_ram(&map, 48, 0x20_0000, BLOCK));
        assert!(has_ram(&map, 48, 0x60_0000, BLOCK));
        assert!(!has_ram(&map, 48, 0x40_0000, BLOCK));

        // Reserved, Unusable, and ACPI NVS are not cacheable RAM;
        // blocks containing ACPI NVS or Reserved classify as Mixed so nkload
        // splits them to 4 KiB Normal Non-Cacheable (`Prot::WC`) rather than
        // `Prot::DEVICE` (which would fault unaligned ACPI loads on arm64).
        let mut mixed = desc(EFI_CONVENTIONAL, 0, 256, 0xF, 48); // 1 MiB
        mixed.extend(desc(EFI_ACPI_NVS, 0x10_0000, 128, 0, 48));
        mixed.extend(desc(EFI_RESERVED, 0x18_0000, 128, 0, 48));
        assert_eq!(block_ram_kind(&mixed, 48, 0, BLOCK), BlockRam::Mixed);
        assert!(has_ram(&mixed, 48, 0, 4096));
        assert!(!has_ram(&mixed, 48, 0x10_0000, 4096));
        assert!(has_firmware_mem(&mixed, 48, 0x10_0000, 4096));
        assert!(!has_ram(&mixed, 48, 0x18_0000, 4096));
        assert!(has_firmware_mem(&mixed, 48, 0x18_0000, 4096));
        // A 2 MiB block partially covered by ACPI NVS above RAM is Mixed, while
        // a full 2 MiB block of EFI_RESERVED/EFI_ACPI_NVS classifies as
        // AllFirmwareMem so nkload maps it with a single 2 MiB WC entry without
        // allocating 4 KiB page tables.
        let nvs_partial = desc(EFI_ACPI_NVS, BLOCK, 16, 0, 48);
        assert_eq!(
            block_ram_kind(&nvs_partial, 48, BLOCK, BLOCK),
            BlockRam::Mixed
        );
        assert_eq!(ram_top(&nvs_partial, 48), BLOCK + 16 * 4096);
        let nvs_full = desc(EFI_RESERVED, BLOCK, 512, 0, 48);
        assert_eq!(
            block_ram_kind(&nvs_full, 48, BLOCK, BLOCK),
            BlockRam::AllFirmwareMem
        );
        let full = desc(EFI_CONVENTIONAL, 0, 512, 0xF, 48);
        assert_eq!(block_ram_kind(&full, 48, 0, BLOCK), BlockRam::AllRam);
        assert_eq!(block_ram_kind(&full, 48, BLOCK, BLOCK), BlockRam::NoRam);
    }

    /// An `EFI_FILE_INFO` for a file or directory called `name`.
    fn file_info(name: &str, attribute: u64) -> Vec<u8> {
        let mut info = vec![0u8; 80];
        info[72..80].copy_from_slice(&attribute.to_le_bytes());
        for c in name.encode_utf16() {
            info.extend_from_slice(&c.to_le_bytes());
        }
        info.extend_from_slice(&[0, 0]);
        info
    }

    #[test]
    fn a_directory_entry_gives_its_name_and_kind() {
        let mut name = [0u8; 32];
        let entry = directory_entry(&file_info("null.sys", 0x20), &mut name);
        assert_eq!(entry, Some((8, false)));
        assert_eq!(&name[..8], b"null.sys");
        let entry = directory_entry(&file_info("drivers", 0x10), &mut name);
        assert_eq!(entry, Some((7, true)));
        assert_eq!(&name[..7], b"drivers");
        // Other attribute bits do not make a directory, nor hide one.
        assert_eq!(
            directory_entry(&file_info("x", 0x27), &mut name),
            Some((1, false))
        );
        assert_eq!(
            directory_entry(&file_info("x", 0x37), &mut name),
            Some((1, true))
        );
    }

    #[test]
    fn a_directory_entry_s_name_is_made_ascii_and_cut_to_fit() {
        let mut name = [0u8; 32];
        let entry = directory_entry(&file_info("caf\u{e9}\u{4e2d}.sys", 0), &mut name);
        assert_eq!(entry, Some((9, false)));
        assert_eq!(&name[..9], b"caf??.sys");
        // A name longer than the room for it is cut, not overrun.
        let mut short = [0xAAu8; 4];
        let entry = directory_entry(&file_info("sioctl.sys", 0), &mut short);
        assert_eq!(entry, Some((4, false)));
        assert_eq!(&short, b"sioc");
        // No room at all, and no name at all.
        assert_eq!(
            directory_entry(&file_info("sioctl.sys", 0x10), &mut []),
            Some((0, true))
        );
        assert_eq!(
            directory_entry(&file_info("", 0), &mut name),
            Some((0, false))
        );
    }

    #[test]
    fn a_directory_entry_reads_only_what_it_was_given() {
        let mut name = [0u8; 8];
        // Too short to hold the attribute.
        assert_eq!(directory_entry(&[0u8; 79], &mut name), None);
        assert_eq!(directory_entry(&[], &mut name), None);
        // A name that runs to the end of the buffer with no terminator,
        // and an odd byte left over.
        let mut info = file_info("ab", 0);
        info.truncate(84);
        assert_eq!(directory_entry(&info, &mut name), Some((2, false)));
        info.push(b'c');
        assert_eq!(directory_entry(&info, &mut name), Some((2, false)));
        assert_eq!(&name[..2], b"ab");
        // Exactly the fixed part: an empty name.
        assert_eq!(directory_entry(&[0u8; 80], &mut name), Some((0, false)));
    }

    #[test]
    fn hd_device_path_parses_gpt_and_mbr() {
        // Leading PCI node (6 bytes), then Media Hard Drive GPT node (42
        // bytes), then End (4 bytes).
        let mut dp = vec![1u8, 1, 6, 0, 0x00, 0x1F];
        let mut hd = [0u8; 42];
        hd[0] = 4; // Media
        hd[1] = 1; // Hard Drive
        hd[2..4].copy_from_slice(&42u16.to_le_bytes());
        hd[4..8].copy_from_slice(&2u32.to_le_bytes()); // partition #2
        hd[8..16].copy_from_slice(&2048u64.to_le_bytes());
        let guid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        hd[24..40].copy_from_slice(&guid);
        hd[40] = 2; // GPT
        hd[41] = SystemPartition::SIG_GPT;
        dp.extend_from_slice(&hd);
        dp.extend_from_slice(&[0x7F, 0xFF, 4, 0]);
        assert_eq!(
            parse_hd_device_path(&dp),
            Some(SystemPartition {
                sig_type: SystemPartition::SIG_GPT,
                _pad: [0; 3],
                number: 2,
                start_lba: 2048,
                sig: guid,
            })
        );
        // MBR node.
        hd[40] = 1;
        hd[41] = SystemPartition::SIG_MBR;
        hd[24..40].fill(0);
        hd[24..28].copy_from_slice(&0x4E4B_0001u32.to_le_bytes());
        let mut mbr = Vec::new();
        mbr.extend_from_slice(&hd);
        mbr.extend_from_slice(&[0x7F, 0xFF, 4, 0]);
        let parsed = parse_hd_device_path(&mbr).expect("MBR node");
        assert_eq!(parsed.sig_type, SystemPartition::SIG_MBR);
        assert_eq!(&parsed.sig[..4], &0x4E4B_0001u32.to_le_bytes());
        // No HD node -> None.
        assert_eq!(parse_hd_device_path(&[0x7F, 0xFF, 4, 0]), None);
    }

    #[test]
    fn windows_times() {
        assert_eq!(windows_time(1601, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(windows_time(1601, 1, 2, 0, 0, 1), Some(864_010_000_000));
        // The Unix epoch, a constant every Windows programmer knows.
        assert_eq!(
            windows_time(1970, 1, 1, 0, 0, 0),
            Some(116_444_736_000_000_000)
        );
        // 2020-01-01, the bound the clock conformance driver checks against.
        assert_eq!(
            windows_time(2020, 1, 1, 0, 0, 0),
            Some(132_223_104_000_000_000)
        );
        // Leap days: 2000 had one, 1900 did not, 2024 did.
        assert_eq!(
            windows_time(2000, 3, 1, 0, 0, 0).unwrap()
                - windows_time(2000, 2, 28, 0, 0, 0).unwrap(),
            2 * 864_000_000_000
        );
        assert!(windows_time(1900, 2, 29, 0, 0, 0).is_none());
        assert!(windows_time(2024, 2, 29, 23, 59, 59).is_some());
        assert!(windows_time(2023, 2, 29, 0, 0, 0).is_none());
        for bad in [
            (1600, 12, 31, 0, 0, 0),
            (65535, 1, 1, 0, 0, 0),
            (2026, 0, 1, 0, 0, 0),
            (2026, 13, 1, 0, 0, 0),
            (2026, 4, 31, 0, 0, 0),
            (2026, 1, 0, 0, 0, 0),
            (2026, 1, 1, 24, 0, 0),
            (2026, 1, 1, 0, 60, 0),
            (2026, 1, 1, 0, 0, 60),
        ] {
            assert!(
                windows_time(bad.0, bad.1, bad.2, bad.3, bad.4, bad.5).is_none(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn block_ram_kind_splits_overlapping_ram_and_reserved() {
        let mut map = Vec::new();
        map.extend_from_slice(&desc(EFI_CONVENTIONAL, 0x20_0000, 512, 0xF, 48));
        map.extend_from_slice(&desc(EFI_RESERVED, 0x20_0000, 1, 0, 48));
        assert_eq!(
            block_ram_kind(&map, 48, 0x20_0000, 0x20_0000),
            BlockRam::Mixed
        );
        // Overlapping RAM + Reserved 4 KiB page falls back conservatively to WC.
        assert_eq!(page_ram_kind(&map, 48, 0x20_0000), BlockRam::AllFirmwareMem);
        // Non-overlapping RAM page in the same block remains RAM.
        assert_eq!(page_ram_kind(&map, 48, 0x20_1000), BlockRam::AllRam);

        let mut fw_dev = Vec::new();
        fw_dev.extend_from_slice(&desc(EFI_RESERVED, 0x40_0000, 512, 0, 48));
        fw_dev.extend_from_slice(&desc(EFI_MMIO, 0x40_0000, 1, 0, 48));
        assert_eq!(
            block_ram_kind(&fw_dev, 48, 0x40_0000, 0x20_0000),
            BlockRam::Mixed
        );
        // Overlapping FirmwareMem + MMIO 4 KiB page falls back conservatively to DEVICE.
        assert_eq!(page_ram_kind(&fw_dev, 48, 0x40_0000), BlockRam::NoRam);
        // Unmapped hole defaults to DEVICE.
        assert_eq!(page_ram_kind(&fw_dev, 48, 0x80_0000), BlockRam::NoRam);
    }

    #[test]
    fn ram_map_matches_linear_classification_on_all_cases() {
        let m = machine();
        let idx = RamMap::from_uefi(&m, 48);
        assert_eq!(idx.ram_top(), ram_top(&m, 48));
        for blk in 0..16u64 {
            let addr = blk * 0x20_0000;
            assert_eq!(
                idx.block_ram_kind(addr, 0x20_0000),
                block_ram_kind(&m, 48, addr, 0x20_0000),
                "blk={blk}"
            );
        }
        assert_eq!(idx.block_ram_kind(u64::MAX, 4096), BlockRam::NoRam);

        let mut overlap = Vec::new();
        overlap.extend_from_slice(&desc(EFI_CONVENTIONAL, 0x20_0000, 512, 0xF, 48));
        overlap.extend_from_slice(&desc(EFI_RESERVED, 0x20_0000, 1, 0, 48));
        overlap.extend_from_slice(&desc(EFI_RESERVED, 0x40_0000, 512, 0, 48));
        overlap.extend_from_slice(&desc(EFI_MMIO, 0x40_0000, 1, 0, 48));
        overlap.extend_from_slice(&desc(EFI_RESERVED, 0x60_0000, 512, 0, 48));
        overlap.extend_from_slice(&desc(EFI_RESERVED, 0x80_0000, 16, 0, 48));
        overlap.extend_from_slice(&desc(EFI_CONVENTIONAL, 0xA0_0000, 0, 0xF, 48));
        let oidx = RamMap::from_uefi(&overlap, 48);
        assert_eq!(oidx.ram_top(), ram_top(&overlap, 48));
        for addr in [0x20_0000u64, 0x40_0000, 0x60_0000, 0x80_0000, 0xC0_0000] {
            assert_eq!(
                oidx.block_ram_kind(addr, 0x20_0000),
                block_ram_kind(&overlap, 48, addr, 0x20_0000),
                "addr={addr:#x}"
            );
        }
        for pg in [0x20_0000u64, 0x20_1000, 0x40_0000, 0x60_0000, 0xC0_0000] {
            assert_eq!(oidx.page_ram_kind(pg), page_ram_kind(&overlap, 48, pg));
        }
        let empty = RamMap::from_uefi(&[], 48);
        assert_eq!(empty.ram_top(), 0);
        assert_eq!(empty.page_ram_kind(0), BlockRam::NoRam);
    }
}
