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

/// Serialize an MBR sector into a Windows `DRIVE_LAYOUT_INFORMATION_EX` buffer.
pub fn build_mbr_layout_ex(mbr: &[u8], bytes_per_sector: u64) -> Vec<u8> {
    if mbr.len() < 512 || mbr[510..512] != MBR_SIGNATURE {
        return build_raw_layout_ex();
    }
    let sig = u32::from_le_bytes([mbr[440], mbr[441], mbr[442], mbr[443]]);
    let mut entries = Vec::new();
    for i in 0..4usize {
        let base = 446 + i * 16;
        let boot = mbr[base] == 0x80;
        let ptype = mbr[base + 4];
        let start_lba = u64::from(u32::from_le_bytes([
            mbr[base + 8],
            mbr[base + 9],
            mbr[base + 10],
            mbr[base + 11],
        ]));
        let sectors = u64::from(u32::from_le_bytes([
            mbr[base + 12],
            mbr[base + 13],
            mbr[base + 14],
            mbr[base + 15],
        ]));
        let recognized = ptype != 0 && sectors != 0;
        let num = if recognized { (i + 1) as u32 } else { 0 };
        entries.push((start_lba, sectors, num, ptype, boot, recognized));
    }

    let total = LAYOUT_EX_HEADER + entries.len() * PARTITION_EX_SIZE;
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&PARTITION_STYLE_MBR.to_le_bytes());
    out[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    // Mbr.Signature @ 0x08
    out[8..12].copy_from_slice(&sig.to_le_bytes());

    for (idx, (start_lba, sectors, num, ptype, boot, recognized)) in entries.into_iter().enumerate()
    {
        let off = LAYOUT_EX_HEADER + idx * PARTITION_EX_SIZE;
        out[off..off + 4].copy_from_slice(&PARTITION_STYLE_MBR.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&(start_lba * bytes_per_sector).to_le_bytes());
        out[off + 16..off + 24].copy_from_slice(&(sectors * bytes_per_sector).to_le_bytes());
        out[off + 24..off + 28].copy_from_slice(&num.to_le_bytes());
        // Mbr union @ +0x20: PartitionType (0), BootIndicator (1), RecognizedPartition (2), HiddenSectors (4)
        out[off + 0x20] = ptype;
        out[off + 0x21] = u8::from(boot);
        out[off + 0x22] = u8::from(recognized);
        out[off + 0x24..off + 0x28].copy_from_slice(&(start_lba as u32).to_le_bytes());
    }
    out
}

/// Serialize a GPT header + entry table into a Windows `DRIVE_LAYOUT_INFORMATION_EX` buffer.
pub fn build_gpt_layout_ex(gpt_hdr: &[u8], table: &[u8], bytes_per_sector: u64) -> Option<Vec<u8>> {
    let (_entry_lba, num_entries, entry_size) = parse_gpt_header(gpt_hdr)?;
    let esz = entry_size as usize;
    let first_usable = u64::from_le_bytes(gpt_hdr[40..48].try_into().ok()?);
    let last_usable = u64::from_le_bytes(gpt_hdr[48..56].try_into().ok()?);
    let usable_len = last_usable
        .saturating_sub(first_usable)
        .saturating_add(1)
        .saturating_mul(bytes_per_sector);

    let mut parsed = Vec::new();
    for i in 0..num_entries as usize {
        let off = i * esz;
        if off + 128 > table.len() {
            break;
        }
        let e = &table[off..off + 128];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let start_lba = u64::from_le_bytes(e[32..40].try_into().ok()?);
        let end_lba = u64::from_le_bytes(e[40..48].try_into().ok()?);
        let attrs = u64::from_le_bytes(e[48..56].try_into().ok()?);
        parsed.push((e, start_lba, end_lba, attrs));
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
    out[0x18..0x20].copy_from_slice(&(first_usable * bytes_per_sector).to_le_bytes());
    out[0x20..0x28].copy_from_slice(&usable_len.to_le_bytes());
    out[0x28..0x2C].copy_from_slice(&num_entries.to_le_bytes());

    for (idx, (e, start_lba, end_lba, attrs)) in parsed.into_iter().enumerate() {
        let off = LAYOUT_EX_HEADER + idx * PARTITION_EX_SIZE;
        let len = end_lba
            .saturating_sub(start_lba)
            .saturating_add(1)
            .saturating_mul(bytes_per_sector);
        out[off..off + 4].copy_from_slice(&PARTITION_STYLE_GPT.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&(start_lba * bytes_per_sector).to_le_bytes());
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
}
