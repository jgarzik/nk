//! Pure MBR and GPT partition table parsing into Windows'
//! `DRIVE_LAYOUT_INFORMATION_EX` wire format (`IoReadPartitionTableEx`).

use alloc::vec;
use alloc::vec::Vec;

/// `PARTITION_STYLE_MBR`, `PARTITION_STYLE_GPT`, `PARTITION_STYLE_RAW`.
pub const PARTITION_STYLE_MBR: u32 = 0;
pub const PARTITION_STYLE_GPT: u32 = 1;
pub const PARTITION_STYLE_RAW: u32 = 2;

/// Size of `DRIVE_LAYOUT_INFORMATION_EX` header before `PartitionEntry[0]`.
pub const LAYOUT_EX_HEADER: usize = 0x30;
/// Size of one `PARTITION_INFORMATION_EX` entry (x86-64 / arm64).
pub const PARTITION_EX_SIZE: usize = 0x90;

const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
/// Upper bound on extended boot record (EBR) links followed for an MBR disk.
const MAX_EBR_CHAIN: usize = 128;

/// Windows WDK `IsContainerPartition(PartitionType)`: extended partition
/// container (`0x05` CHS or `0x0F` LBA).
pub const fn is_container_partition(ptype: u8) -> bool {
    matches!(ptype, 0x05 | 0x0F)
}

/// Windows WDK `IsRecognizedPartition(PartitionType)`: returns `true` for
/// standard Windows-recognized MBR partition types (FAT12/16/32, IFS/NTFS/exFAT,
/// LDM, and their hidden variants) and `false` for empty slots, extended
/// containers (`0x05`/`0x0F`), GPT protective (`0xEE`), and unknown types.
pub const fn is_recognized_partition(ptype: u8) -> bool {
    matches!(
        ptype & !0x10,
        0x01 // PARTITION_FAT_12
            | 0x04 // PARTITION_FAT_16
            | 0x06 // PARTITION_HUGE
            | 0x07 // PARTITION_IFS (NTFS / exFAT / HPFS)
            | 0x0B // PARTITION_FAT32
            | 0x0C // PARTITION_FAT32_XINT13
            | 0x0E // PARTITION_XINT13
    ) || ptype == 0x42 // PARTITION_LDM
}

/// Returns `true` when sector 0 is a valid MBR whose first non-empty entry
/// has partition type `0xEE` (GPT protective MBR).
pub fn is_protective_mbr(mbr: &[u8]) -> bool {
    if mbr.len() < 512 || mbr[510..512] != MBR_SIGNATURE {
        return false;
    }
    (0..4).any(|i| mbr[446 + i * 16 + 4] == 0xEE)
}

/// Parse GPT header from LBA 1 (`gpt_hdr`), returning `(entry_lba, num_entries, entry_size)`.
pub fn parse_gpt_header(gpt_hdr: &[u8]) -> Option<(u64, u32, u32)> {
    if gpt_hdr.len() < 92 || &gpt_hdr[0..8] != GPT_SIGNATURE {
        return None;
    }
    let entry_lba = u64::from_le_bytes(gpt_hdr[72..80].try_into().ok()?);
    let num_entries = u32::from_le_bytes(gpt_hdr[80..84].try_into().ok()?);
    let entry_size = u32::from_le_bytes(gpt_hdr[84..88].try_into().ok()?);
    if entry_size < 128 || num_entries == 0 || num_entries > 4096 {
        return None;
    }
    Some((entry_lba, num_entries, entry_size))
}

struct MbrEntry {
    start_offset: u64,
    length: u64,
    number: u32,
    ptype: u8,
    boot: bool,
    recognized: bool,
    hidden_sectors: u32,
}

fn read_mbr_slot(sector: &[u8], slot: usize) -> (bool, u8, u64, u64) {
    let base = 446 + slot * 16;
    let boot = sector[base] == 0x80;
    let ptype = sector[base + 4];
    let start_lba = u64::from(u32::from_le_bytes([
        sector[base + 8],
        sector[base + 9],
        sector[base + 10],
        sector[base + 11],
    ]));
    let sectors = u64::from(u32::from_le_bytes([
        sector[base + 12],
        sector[base + 13],
        sector[base + 14],
        sector[base + 15],
    ]));
    (boot, ptype, start_lba, sectors)
}

/// Serialize an MBR sector into a Windows `DRIVE_LAYOUT_INFORMATION_EX` buffer
/// without following extended partition EBR chains (useful when only sector 0
/// is available).
#[cfg(test)]
pub fn build_mbr_layout_ex(mbr: &[u8], bytes_per_sector: u64) -> Vec<u8> {
    build_mbr_layout_ex_with_reader(mbr, bytes_per_sector, |_| None)
}

/// Serialize an MBR sector (and any logical partitions reachable through an
/// extended partition's EBR chain, up to [`MAX_EBR_CHAIN`] links) into a
/// Windows `DRIVE_LAYOUT_INFORMATION_EX` buffer.
pub fn build_mbr_layout_ex_with_reader<F>(
    mbr: &[u8],
    bytes_per_sector: u64,
    mut read_sector: F,
) -> Vec<u8>
where
    F: FnMut(u64) -> Option<Vec<u8>>,
{
    if mbr.len() < 512 || mbr[510..512] != MBR_SIGNATURE || bytes_per_sector == 0 {
        return build_raw_layout_ex();
    }
    let sig = u32::from_le_bytes([mbr[440], mbr[441], mbr[442], mbr[443]]);
    let mut entries = Vec::new();
    let mut next_num: u32 = 1;
    let mut extended_base: Option<u64> = None;

    for i in 0..4usize {
        let (boot, ptype, start_lba, sectors) = read_mbr_slot(mbr, i);
        let container = is_container_partition(ptype);
        if container && sectors != 0 && extended_base.is_none() {
            extended_base = Some(start_lba);
        }
        let recognized = !container && sectors != 0 && is_recognized_partition(ptype);
        let number = if recognized {
            let n = next_num;
            next_num += 1;
            n
        } else {
            0
        };
        entries.push(MbrEntry {
            start_offset: start_lba.saturating_mul(bytes_per_sector),
            length: sectors.saturating_mul(bytes_per_sector),
            number,
            ptype,
            boot,
            recognized,
            hidden_sectors: start_lba as u32,
        });
    }

    // Walk bounded EBR chain for logical drives inside the extended container.
    if let Some(ext_base) = extended_base {
        let mut cur_ebr = ext_base;
        let mut visited = Vec::new();
        for _ in 0..MAX_EBR_CHAIN {
            if visited.contains(&cur_ebr) {
                break;
            }
            visited.push(cur_ebr);
            let Some(ebr) = read_sector(cur_ebr) else {
                break;
            };
            if ebr.len() < 512 || ebr[510..512] != MBR_SIGNATURE {
                break;
            }
            // Slot 0: logical drive relative to `cur_ebr`.
            let (boot, ptype, rel_start, sectors) = read_mbr_slot(&ebr, 0);
            if ptype != 0
                && !is_container_partition(ptype)
                && sectors != 0
                && let Some(abs_lba) = cur_ebr.checked_add(rel_start)
                && let Some(start_offset) = abs_lba.checked_mul(bytes_per_sector)
                && let Some(length) = sectors.checked_mul(bytes_per_sector)
            {
                let recognized = is_recognized_partition(ptype);
                let number = if recognized {
                    let n = next_num;
                    next_num += 1;
                    n
                } else {
                    0
                };
                entries.push(MbrEntry {
                    start_offset,
                    length,
                    number,
                    ptype,
                    boot,
                    recognized,
                    hidden_sectors: rel_start as u32,
                });
            }
            // Slot 1 (or any slot 1..4): next EBR link relative to `ext_base`.
            let mut next_ebr = None;
            for s in 1..4usize {
                let (_, ntype, nrel, nsecs) = read_mbr_slot(&ebr, s);
                if is_container_partition(ntype) && nrel != 0 && nsecs != 0 {
                    next_ebr = ext_base.checked_add(nrel);
                    break;
                }
            }
            let Some(next) = next_ebr else {
                break;
            };
            cur_ebr = next;
        }
    }

    // Pad MBR layout count to a multiple of 4 (matching Windows IoReadPartitionTableEx).
    let padded_count = entries.len().next_multiple_of(4);
    let total = LAYOUT_EX_HEADER + padded_count * PARTITION_EX_SIZE;
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&PARTITION_STYLE_MBR.to_le_bytes());
    out[4..8].copy_from_slice(&(padded_count as u32).to_le_bytes());
    // Mbr.Signature @ 0x08
    out[8..12].copy_from_slice(&sig.to_le_bytes());

    for (idx, e) in entries.into_iter().enumerate() {
        let off = LAYOUT_EX_HEADER + idx * PARTITION_EX_SIZE;
        out[off..off + 4].copy_from_slice(&PARTITION_STYLE_MBR.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&e.start_offset.to_le_bytes());
        out[off + 16..off + 24].copy_from_slice(&e.length.to_le_bytes());
        out[off + 24..off + 28].copy_from_slice(&e.number.to_le_bytes());
        // Mbr union @ +0x20: PartitionType (0), BootIndicator (1), RecognizedPartition (2), HiddenSectors (4)
        out[off + 0x20] = e.ptype;
        out[off + 0x21] = u8::from(e.boot);
        out[off + 0x22] = u8::from(e.recognized);
        out[off + 0x24..off + 0x28].copy_from_slice(&e.hidden_sectors.to_le_bytes());
    }
    out
}

/// Serialize a GPT header + entry table into a Windows `DRIVE_LAYOUT_INFORMATION_EX` buffer.
pub fn build_gpt_layout_ex(gpt_hdr: &[u8], table: &[u8], bytes_per_sector: u64) -> Option<Vec<u8>> {
    if bytes_per_sector == 0 {
        return None;
    }
    let (_entry_lba, num_entries, entry_size) = parse_gpt_header(gpt_hdr)?;
    let esz = entry_size as usize;
    let first_usable = u64::from_le_bytes(gpt_hdr[40..48].try_into().ok()?);
    let last_usable = u64::from_le_bytes(gpt_hdr[48..56].try_into().ok()?);
    let usable_start = first_usable.checked_mul(bytes_per_sector)?;
    let usable_len = last_usable
        .checked_sub(first_usable)
        .and_then(|d| d.checked_add(1))
        .and_then(|n| n.checked_mul(bytes_per_sector))?;

    let mut parsed = Vec::new();
    for i in 0..num_entries as usize {
        let Some(off) = i.checked_mul(esz) else {
            break;
        };
        if off.checked_add(128).is_none_or(|end| end > table.len()) {
            break;
        }
        let e = &table[off..off + 128];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let start_lba = u64::from_le_bytes(e[32..40].try_into().ok()?);
        let end_lba = u64::from_le_bytes(e[40..48].try_into().ok()?);
        let attrs = u64::from_le_bytes(e[48..56].try_into().ok()?);
        // Reject crafted/corrupt entries whose byte offset or length overflows u64.
        let Some(start_off) = start_lba.checked_mul(bytes_per_sector) else {
            continue;
        };
        let Some(len) = end_lba
            .checked_sub(start_lba)
            .and_then(|d| d.checked_add(1))
            .and_then(|n| n.checked_mul(bytes_per_sector))
        else {
            continue;
        };
        parsed.push((e, start_off, len, attrs));
    }

    let count = parsed.len();
    let alloc_entries = count.max(1);
    let total = LAYOUT_EX_HEADER + alloc_entries * PARTITION_EX_SIZE;
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&PARTITION_STYLE_GPT.to_le_bytes());
    out[4..8].copy_from_slice(&(count as u32).to_le_bytes());
    // Gpt union @ 0x08: DiskId (16 @ 0x08), StartingUsableOffset (8 @ 0x18),
    // UsableLength (8 @ 0x20), MaxPartitionCount (4 @ 0x28).
    out[0x08..0x18].copy_from_slice(&gpt_hdr[56..72]);
    out[0x18..0x20].copy_from_slice(&usable_start.to_le_bytes());
    out[0x20..0x28].copy_from_slice(&usable_len.to_le_bytes());
    out[0x28..0x2C].copy_from_slice(&num_entries.to_le_bytes());

    for (idx, (e, start_off, len, attrs)) in parsed.into_iter().enumerate() {
        let off = LAYOUT_EX_HEADER + idx * PARTITION_EX_SIZE;
        out[off..off + 4].copy_from_slice(&PARTITION_STYLE_GPT.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&start_off.to_le_bytes());
        out[off + 16..off + 24].copy_from_slice(&len.to_le_bytes());
        out[off + 24..off + 28].copy_from_slice(&((idx + 1) as u32).to_le_bytes());
        // Gpt union @ +0x20: PartitionType (16), PartitionId (16), Attributes (8), Name ([u16; 36] = 72)
        out[off + 0x20..off + 0x30].copy_from_slice(&e[0..16]);
        out[off + 0x30..off + 0x40].copy_from_slice(&e[16..32]);
        out[off + 0x40..off + 0x48].copy_from_slice(&attrs.to_le_bytes());
        out[off + 0x48..off + 0x90].copy_from_slice(&e[56..128]);
    }
    Some(out)
}

/// Build an empty `PARTITION_STYLE_RAW` layout for an unpartitioned disk.
pub fn build_raw_layout_ex() -> Vec<u8> {
    let mut out = vec![0u8; LAYOUT_EX_HEADER + PARTITION_EX_SIZE];
    out[0..4].copy_from_slice(&PARTITION_STYLE_RAW.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_when_no_signature() {
        let sector = [0u8; 512];
        assert!(!is_protective_mbr(&sector));
        let layout = build_mbr_layout_ex(&sector, 512);
        assert_eq!(
            u32::from_le_bytes(layout[0..4].try_into().unwrap()),
            PARTITION_STYLE_RAW
        );
        assert_eq!(u32::from_le_bytes(layout[4..8].try_into().unwrap()), 0);
    }

    #[test]
    fn mbr_parses_primary_partition() {
        let mut sector = [0u8; 512];
        sector[440..444].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        sector[446] = 0x80; // bootable
        sector[446 + 4] = 0x0C; // FAT32 LBA
        sector[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        sector[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());
        sector[510..512].copy_from_slice(&MBR_SIGNATURE);

        assert!(!is_protective_mbr(&sector));
        let layout = build_mbr_layout_ex(&sector, 512);
        assert_eq!(
            u32::from_le_bytes(layout[0..4].try_into().unwrap()),
            PARTITION_STYLE_MBR
        );
        assert_eq!(u32::from_le_bytes(layout[4..8].try_into().unwrap()), 4);
        assert_eq!(
            u32::from_le_bytes(layout[8..12].try_into().unwrap()),
            0x1234_5678
        );
        let p0 = &layout[LAYOUT_EX_HEADER..LAYOUT_EX_HEADER + PARTITION_EX_SIZE];
        assert_eq!(
            u64::from_le_bytes(p0[8..16].try_into().unwrap()),
            2048 * 512
        );
        assert_eq!(
            u64::from_le_bytes(p0[16..24].try_into().unwrap()),
            4096 * 512
        );
        assert_eq!(u32::from_le_bytes(p0[24..28].try_into().unwrap()), 1);
        assert_eq!(p0[0x20], 0x0C);
        assert_eq!(p0[0x21], 1);
        assert_eq!(p0[0x22], 1);
    }

    #[test]
    fn gpt_parses_header_and_entries() {
        let mut mbr = [0u8; 512];
        mbr[446 + 4] = 0xEE;
        mbr[510..512].copy_from_slice(&MBR_SIGNATURE);
        assert!(is_protective_mbr(&mbr));

        let mut hdr = [0u8; 512];
        hdr[0..8].copy_from_slice(GPT_SIGNATURE);
        hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
        hdr[48..56].copy_from_slice(&1000u64.to_le_bytes());
        hdr[56..72].copy_from_slice(&[0xAB; 16]);
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
        hdr[80..84].copy_from_slice(&4u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());

        let mut tbl = vec![0u8; 512];
        tbl[0..16].copy_from_slice(&[1u8; 16]);
        tbl[16..32].copy_from_slice(&[2u8; 16]);
        tbl[32..40].copy_from_slice(&2048u64.to_le_bytes());
        tbl[40..48].copy_from_slice(&4095u64.to_le_bytes());
        tbl[48..56].copy_from_slice(&0x55u64.to_le_bytes());

        assert_eq!(parse_gpt_header(&hdr), Some((2, 4, 128)));
        assert_eq!(parse_gpt_header(&[0u8; 64]), None);
        let layout = build_gpt_layout_ex(&hdr, &tbl, 512).unwrap();
        assert_eq!(
            u32::from_le_bytes(layout[0..4].try_into().unwrap()),
            PARTITION_STYLE_GPT
        );
        assert_eq!(u32::from_le_bytes(layout[4..8].try_into().unwrap()), 1);
        assert_eq!(&layout[0x08..0x18], &[0xAB; 16]);
        let p0 = &layout[LAYOUT_EX_HEADER..LAYOUT_EX_HEADER + PARTITION_EX_SIZE];
        assert_eq!(
            u64::from_le_bytes(p0[8..16].try_into().unwrap()),
            2048 * 512
        );
        assert_eq!(
            u64::from_le_bytes(p0[16..24].try_into().unwrap()),
            2048 * 512
        );
        assert_eq!(&p0[0x20..0x30], &[1u8; 16]);
        assert_eq!(u64::from_le_bytes(p0[0x40..0x48].try_into().unwrap()), 0x55);
    }

    #[test]
    fn gpt_rejects_overflowing_lbas_without_panicking() {
        let mut hdr = [0u8; 512];
        hdr[0..8].copy_from_slice(GPT_SIGNATURE);
        hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
        hdr[48..56].copy_from_slice(&1000u64.to_le_bytes());
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
        hdr[80..84].copy_from_slice(&3u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());

        // Entry 0: crafted StartingLBA that would overflow start_lba * 512.
        // Entry 1: inverted EndLBA < StartingLBA.
        // Entry 2: valid entry.
        let mut tbl = vec![0u8; 3 * 128];
        tbl[0..16].copy_from_slice(&[1u8; 16]);
        tbl[32..40].copy_from_slice(&0x0100_0000_0000_0000u64.to_le_bytes());
        tbl[40..48].copy_from_slice(&0x0100_0000_0000_1000u64.to_le_bytes());

        tbl[128..144].copy_from_slice(&[2u8; 16]);
        tbl[128 + 32..128 + 40].copy_from_slice(&500u64.to_le_bytes());
        tbl[128 + 40..128 + 48].copy_from_slice(&100u64.to_le_bytes());

        tbl[256..272].copy_from_slice(&[3u8; 16]);
        tbl[256 + 32..256 + 40].copy_from_slice(&2048u64.to_le_bytes());
        tbl[256 + 40..256 + 48].copy_from_slice(&4095u64.to_le_bytes());

        let layout = build_gpt_layout_ex(&hdr, &tbl, 512).unwrap();
        // Only the 1 valid entry survives; the overflowing and inverted ones are skipped.
        assert_eq!(u32::from_le_bytes(layout[4..8].try_into().unwrap()), 1);
        let p0 = &layout[LAYOUT_EX_HEADER..LAYOUT_EX_HEADER + PARTITION_EX_SIZE];
        assert_eq!(&p0[0x20..0x30], &[3u8; 16]);

        // Crafted first_usable overflow rejects the whole GPT header cleanly.
        hdr[40..48].copy_from_slice(&0x0100_0000_0000_0000u64.to_le_bytes());
        assert!(build_gpt_layout_ex(&hdr, &tbl, 512).is_none());
        assert!(build_gpt_layout_ex(&hdr, &tbl, 0).is_none());
    }

    #[test]
    fn mbr_ebr_chain_and_recognized_rules() {
        assert!(is_recognized_partition(0x07));
        assert!(is_recognized_partition(0x0C));
        assert!(is_recognized_partition(0x17)); // hidden NTFS
        assert!(is_recognized_partition(0x42)); // LDM
        assert!(!is_recognized_partition(0x00));
        assert!(!is_recognized_partition(0x05));
        assert!(!is_recognized_partition(0x0F));
        assert!(!is_recognized_partition(0x83)); // Linux ext

        // MBR: slot 0 = NTFS primary, slot 1 = 0x0F extended container at LBA 10000,
        // slot 2 = unrecognized Linux 0x83.
        let mut mbr = [0u8; 512];
        mbr[446 + 4] = 0x07;
        mbr[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        mbr[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());
        let s1 = 446 + 16;
        mbr[s1 + 4] = 0x0F;
        mbr[s1 + 8..s1 + 12].copy_from_slice(&10_000u32.to_le_bytes());
        mbr[s1 + 12..s1 + 16].copy_from_slice(&50_000u32.to_le_bytes());
        let s2 = 446 + 32;
        mbr[s2 + 4] = 0x83;
        mbr[s2 + 8..s2 + 12].copy_from_slice(&60_000u32.to_le_bytes());
        mbr[s2 + 12..s2 + 16].copy_from_slice(&1000u32.to_le_bytes());
        mbr[510..512].copy_from_slice(&MBR_SIGNATURE);

        // EBR 1 at LBA 10000: logical FAT32 at +63 (len 8000), next EBR at ext_base + 10000.
        let mut ebr1 = vec![0u8; 512];
        ebr1[446 + 4] = 0x0C;
        ebr1[446 + 8..446 + 12].copy_from_slice(&63u32.to_le_bytes());
        ebr1[446 + 12..446 + 16].copy_from_slice(&8000u32.to_le_bytes());
        ebr1[446 + 16 + 4] = 0x05;
        ebr1[446 + 16 + 8..446 + 16 + 12].copy_from_slice(&10_000u32.to_le_bytes());
        ebr1[446 + 16 + 12..446 + 16 + 16].copy_from_slice(&10_000u32.to_le_bytes());
        ebr1[510..512].copy_from_slice(&MBR_SIGNATURE);

        // EBR 2 at LBA 20000: logical NTFS at +63 (len 9000), cyclic link back to ext_base + 0!
        let mut ebr2 = vec![0u8; 512];
        ebr2[446 + 4] = 0x07;
        ebr2[446 + 8..446 + 12].copy_from_slice(&63u32.to_le_bytes());
        ebr2[446 + 12..446 + 16].copy_from_slice(&9000u32.to_le_bytes());
        ebr2[446 + 16 + 4] = 0x05;
        ebr2[446 + 16 + 8..446 + 16 + 12].copy_from_slice(&10_000u32.to_le_bytes());
        ebr2[446 + 16 + 12..446 + 16 + 16].copy_from_slice(&1000u32.to_le_bytes());
        ebr2[510..512].copy_from_slice(&MBR_SIGNATURE);

        let layout = build_mbr_layout_ex_with_reader(&mbr, 512, |lba| match lba {
            10_000 => Some(ebr1.clone()),
            20_000 => Some(ebr2.clone()),
            _ => None,
        });
        // 4 primary + 2 logical = 6 entries, padded to multiple of 4 => 8 entries.
        assert_eq!(u32::from_le_bytes(layout[4..8].try_into().unwrap()), 8);
        let entry = |i: usize| {
            &layout[LAYOUT_EX_HEADER + i * PARTITION_EX_SIZE
                ..LAYOUT_EX_HEADER + (i + 1) * PARTITION_EX_SIZE]
        };
        // Primary 0: NTFS, PartitionNumber = 1, Recognized = 1.
        assert_eq!(u32::from_le_bytes(entry(0)[24..28].try_into().unwrap()), 1);
        assert_eq!(entry(0)[0x22], 1);
        // Primary 1: 0x0F container, PartitionNumber = 0, Recognized = 0.
        assert_eq!(u32::from_le_bytes(entry(1)[24..28].try_into().unwrap()), 0);
        assert_eq!(entry(1)[0x22], 0);
        // Primary 2: 0x83 unrecognized, PartitionNumber = 0, Recognized = 0.
        assert_eq!(u32::from_le_bytes(entry(2)[24..28].try_into().unwrap()), 0);
        assert_eq!(entry(2)[0x22], 0);
        // Logical 1 (index 4): FAT32 @ LBA 10063, PartitionNumber = 2, Recognized = 1.
        assert_eq!(
            u64::from_le_bytes(entry(4)[8..16].try_into().unwrap()),
            10_063 * 512
        );
        assert_eq!(u32::from_le_bytes(entry(4)[24..28].try_into().unwrap()), 2);
        assert_eq!(entry(4)[0x22], 1);
        // Logical 2 (index 5): NTFS @ LBA 20063, PartitionNumber = 3, Recognized = 1 (cycle stopped).
        assert_eq!(
            u64::from_le_bytes(entry(5)[8..16].try_into().unwrap()),
            20_063 * 512
        );
        assert_eq!(u32::from_le_bytes(entry(5)[24..28].try_into().unwrap()), 3);
        assert_eq!(entry(5)[0x22], 1);
    }
}
