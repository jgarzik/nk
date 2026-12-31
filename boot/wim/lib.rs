//! Clean-room WIM (Windows Imaging Format) reader and SDI layout helper.
//!
//! Pure `#![no_std]`, zero-unsafe parser for Microsoft's WIM format used by
//! `nkload` to read `\Windows\System32\config\SYSTEM` and boot-start drivers
//! directly from an untouched `\sources\boot.wim` before handing the intact
//! SDI + WIM buffer to `ramdisk.sys` + `wimfsf.sys` + `fbwf.sys`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod lzx;
pub mod sdi;

use alloc::vec;
use alloc::vec::Vec;
use nk_lib::rtl::compress::{COMPRESSION_FORMAT_XPRESS_HUFF, decompress_buffer};

const WIM_MAGIC: &[u8; 8] = b"MSWIM\0\0\0";
const WIM_HEADER_SIZE: usize = 208;
const RESHDR_DISK_SIZE: usize = 50;

/// Header flags (`WIMHEADER_V1_PACKED.dwFlags`).
const FLAG_COMPRESSION: u32 = 0x0000_0002;
const FLAG_COMPRESS_XPRESS: u32 = 0x0002_0000;
const FLAG_COMPRESS_LZX: u32 = 0x0004_0000;

/// Resource flags (high byte of `RESHDR_DISK_SHORT.size_and_flags`).
const RESHDR_FLAG_METADATA: u8 = 0x02;
const RESHDR_FLAG_COMPRESSED: u8 = 0x04;

/// Directory attribute bit for subdirectories.
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// Compression scheme recorded in a WIM header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    Xpress,
    Lzx,
}

/// Resource descriptor (`RESHDR_DISK_SHORT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResHdr {
    pub size_in_wim: u64,
    pub flags: u8,
    pub offset: u64,
    pub original_size: u64,
}

impl ResHdr {
    fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 24 {
            return None;
        }
        let sf = u64::from_le_bytes(b[0..8].try_into().ok()?);
        let offset = u64::from_le_bytes(b[8..16].try_into().ok()?);
        let original_size = u64::from_le_bytes(b[16..24].try_into().ok()?);
        Some(Self {
            size_in_wim: sf & ((1u64 << 56) - 1),
            flags: (sf >> 56) as u8,
            offset,
            original_size,
        })
    }

    pub const fn is_compressed(&self) -> bool {
        self.flags & RESHDR_FLAG_COMPRESSED != 0
    }

    pub const fn is_metadata(&self) -> bool {
        self.flags & RESHDR_FLAG_METADATA != 0
    }
}

/// Errors returned while parsing or extracting from a WIM image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WimError {
    TooSmall,
    BadMagic,
    UnsupportedCompression,
    OutOfBounds,
    Corrupt,
    DecompressFailed,
    NotFound,
}

/// Parsed WIM header and in-memory lookup table for one WIM archive.
pub struct Wim<'a> {
    data: &'a [u8],
    pub compression: Compression,
    pub chunk_size: usize,
    pub image_count: u32,
    pub boot_index: u32,
    /// Lookup entries sorted by 20-byte SHA-1 hash for O(log n) stream lookup.
    lookup: Vec<([u8; 20], ResHdr)>,
    /// Decompressed boot image metadata resource (cached once on open).
    metadata: Vec<u8>,
    /// Offset of the root `DIRENTRY` inside `metadata`.
    root_dir_offset: usize,
}

impl<'a> Wim<'a> {
    /// Parse a WIM image in memory and load its lookup table and boot metadata.
    pub fn parse(data: &'a [u8]) -> Result<Self, WimError> {
        if data.len() < WIM_HEADER_SIZE {
            return Err(WimError::TooSmall);
        }
        if &data[..8] != WIM_MAGIC {
            return Err(WimError::BadMagic);
        }
        let cb_size = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
        if cb_size < WIM_HEADER_SIZE {
            return Err(WimError::Corrupt);
        }
        let flags = u32::from_le_bytes(data[16..20].try_into().unwrap());
        let chunk_size = u32::from_le_bytes(data[20..24].try_into().unwrap()) as usize;
        let image_count = u32::from_le_bytes(data[44..48].try_into().unwrap());
        let offset_table = ResHdr::parse(&data[0x30..0x48]).ok_or(WimError::Corrupt)?;
        let boot_metadata = ResHdr::parse(&data[0x60..0x78]).ok_or(WimError::Corrupt)?;
        let boot_index = u32::from_le_bytes(data[0x78..0x7C].try_into().unwrap());

        let compression = if flags & FLAG_COMPRESSION == 0 {
            Compression::None
        } else if flags & FLAG_COMPRESS_LZX != 0 {
            Compression::Lzx
        } else if flags & FLAG_COMPRESS_XPRESS != 0 {
            Compression::Xpress
        } else {
            return Err(WimError::UnsupportedCompression);
        };

        let max_chunk = match compression {
            Compression::None => usize::MAX,
            Compression::Lzx => 32768,
            Compression::Xpress => 65536,
        };
        if compression != Compression::None && (chunk_size == 0 || chunk_size > max_chunk) {
            return Err(WimError::UnsupportedCompression);
        }
        let chunk_size = if chunk_size == 0 { 32768 } else { chunk_size };

        let ot_bytes = read_resource_raw(data, offset_table, compression, chunk_size)?;
        if ot_bytes.len() % RESHDR_DISK_SIZE != 0 {
            return Err(WimError::Corrupt);
        }
        let n_entries = ot_bytes.len() / RESHDR_DISK_SIZE;
        let mut lookup = Vec::new();
        lookup
            .try_reserve_exact(n_entries)
            .map_err(|_| WimError::Corrupt)?;
        let mut first_meta: Option<ResHdr> = None;
        let mut target_meta_idx = boot_index.saturating_sub(1);
        let mut seen_meta = 0u32;

        for chunk in ot_bytes.as_chunks::<RESHDR_DISK_SIZE>().0 {
            let hdr = ResHdr::parse(&chunk[..24]).ok_or(WimError::Corrupt)?;
            let mut hash = [0u8; 20];
            hash.copy_from_slice(&chunk[30..50]);
            if hdr.is_metadata() {
                if seen_meta == target_meta_idx || first_meta.is_none() {
                    first_meta = Some(hdr);
                    if seen_meta == target_meta_idx {
                        target_meta_idx = u32::MAX;
                    }
                }
                seen_meta += 1;
            } else {
                lookup.push((hash, hdr));
            }
        }
        lookup.sort_unstable_by_key(|a| a.0);

        let meta_hdr = if boot_metadata.original_size > 0 && boot_metadata.offset > 0 {
            boot_metadata
        } else {
            first_meta.ok_or(WimError::Corrupt)?
        };
        let metadata = read_resource_raw(data, meta_hdr, compression, chunk_size)?;
        let root_dir_offset = security_block_end(&metadata)?;

        Ok(Self {
            data,
            compression,
            chunk_size,
            image_count,
            boot_index,
            lookup,
            metadata,
            root_dir_offset,
        })
    }

    /// Read a file inside the boot image by Windows path (e.g.
    /// `\Windows\System32\config\SYSTEM` or `Windows\System32\drivers\ntfs.sys`).
    /// Comparison is ASCII case-insensitive.
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, WimError> {
        let mut dir_off = self.root_dir_offset;
        // The first entry at `root_dir_offset` is the root directory itself
        // (empty name); step into its `subdir_offset`.
        let root_entry = parse_direntry(&self.metadata, dir_off)?;
        if root_entry.subdir_offset == 0 {
            return Err(WimError::NotFound);
        }
        dir_off = usize::try_from(root_entry.subdir_offset).map_err(|_| WimError::Corrupt)?;

        let parts: Vec<&str> = path.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return Err(WimError::NotFound);
        }

        for (depth, component) in parts.iter().enumerate() {
            let is_last = depth + 1 == parts.len();
            let entry = find_in_dir(&self.metadata, dir_off, component)?;
            if is_last {
                if entry.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    return Err(WimError::NotFound);
                }
                if entry.hash == [0u8; 20] {
                    // Zero-length file has an all-zero hash and no lookup entry.
                    return Ok(Vec::new());
                }
                let res = self.lookup_hash(&entry.hash).ok_or(WimError::NotFound)?;
                return read_resource_raw(self.data, res, self.compression, self.chunk_size);
            }
            if entry.subdir_offset == 0 {
                return Err(WimError::NotFound);
            }
            dir_off = usize::try_from(entry.subdir_offset).map_err(|_| WimError::Corrupt)?;
        }
        Err(WimError::NotFound)
    }

    /// Number of non-metadata file resources indexed in the lookup table.
    pub fn resource_count(&self) -> usize {
        self.lookup.len()
    }

    fn lookup_hash(&self, hash: &[u8; 20]) -> Option<ResHdr> {
        let idx = self.lookup.binary_search_by(|e| e.0.cmp(hash)).ok()?;
        Some(self.lookup[idx].1)
    }
}

fn security_block_end(meta: &[u8]) -> Result<usize, WimError> {
    if meta.len() < 8 {
        return Err(WimError::Corrupt);
    }
    let total_len = u32::from_le_bytes(meta[0..4].try_into().unwrap()) as usize;
    let end = if total_len == 0 {
        8
    } else {
        total_len.next_multiple_of(8)
    };
    if end > meta.len() {
        return Err(WimError::Corrupt);
    }
    Ok(end)
}

struct DirEntry<'a> {
    length: usize,
    attributes: u32,
    subdir_offset: u64,
    hash: [u8; 20],
    name_utf16le: &'a [u8],
}

/// Fixed header size of `DIRENTRY` before `FileName` (0x66 bytes = 102 bytes).
const DIRENTRY_FIXED: usize = 102;

fn parse_direntry(meta: &[u8], off: usize) -> Result<DirEntry<'_>, WimError> {
    let hdr_end = off.checked_add(8).ok_or(WimError::Corrupt)?;
    if hdr_end > meta.len() {
        return Err(WimError::Corrupt);
    }
    let len = usize::try_from(u64::from_le_bytes(meta[off..hdr_end].try_into().unwrap()))
        .map_err(|_| WimError::Corrupt)?;
    if len == 0 {
        return Ok(DirEntry {
            length: 0,
            attributes: 0,
            subdir_offset: 0,
            hash: [0u8; 20],
            name_utf16le: &[],
        });
    }
    let rec_end = off.checked_add(len).ok_or(WimError::Corrupt)?;
    if len < DIRENTRY_FIXED || rec_end > meta.len() {
        return Err(WimError::Corrupt);
    }
    let rec = &meta[off..rec_end];
    let attributes = u32::from_le_bytes(rec[0x08..0x0C].try_into().unwrap());
    let subdir_offset = u64::from_le_bytes(rec[0x10..0x18].try_into().unwrap());
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&rec[0x40..0x54]);
    let name_len = usize::from(u16::from_le_bytes(rec[0x64..0x66].try_into().unwrap()));
    let name_end = DIRENTRY_FIXED + name_len;
    if name_end > rec.len() || name_len % 2 != 0 {
        return Err(WimError::Corrupt);
    }
    Ok(DirEntry {
        length: len,
        attributes,
        subdir_offset,
        hash,
        name_utf16le: &rec[DIRENTRY_FIXED..name_end],
    })
}

fn eq_utf16le_ascii_ci(utf16le: &[u8], ascii: &str) -> bool {
    if utf16le.len() != ascii.len() * 2 {
        return false;
    }
    for (pair, want) in utf16le.as_chunks::<2>().0.iter().zip(ascii.bytes()) {
        let ch = u16::from_le_bytes(*pair);
        if ch > 0x7F || !(ch as u8).eq_ignore_ascii_case(&want) {
            return false;
        }
    }
    true
}

fn find_in_dir<'a>(meta: &'a [u8], mut off: usize, name: &str) -> Result<DirEntry<'a>, WimError> {
    loop {
        let entry = parse_direntry(meta, off)?;
        if entry.length == 0 {
            return Err(WimError::NotFound);
        }
        if eq_utf16le_ascii_ci(entry.name_utf16le, name) {
            return Ok(entry);
        }
        off = off.checked_add(entry.length).ok_or(WimError::Corrupt)?;
    }
}

fn read_resource_raw(
    wim: &[u8],
    hdr: ResHdr,
    compression: Compression,
    chunk_size: usize,
) -> Result<Vec<u8>, WimError> {
    let start = usize::try_from(hdr.offset).map_err(|_| WimError::OutOfBounds)?;
    let raw_len = usize::try_from(hdr.size_in_wim).map_err(|_| WimError::OutOfBounds)?;
    let orig_len = usize::try_from(hdr.original_size).map_err(|_| WimError::OutOfBounds)?;
    let end = start.checked_add(raw_len).ok_or(WimError::OutOfBounds)?;
    if end > wim.len() {
        return Err(WimError::OutOfBounds);
    }
    let slice = &wim[start..end];
    if orig_len == 0 {
        return Ok(Vec::new());
    }
    if !hdr.is_compressed() || compression == Compression::None {
        if slice.len() < orig_len {
            return Err(WimError::Corrupt);
        }
        return Ok(slice[..orig_len].to_vec());
    }

    let n_chunks = orig_len.div_ceil(chunk_size);
    let entry_size = if hdr.original_size < (1u64 << 32) {
        4usize
    } else {
        8usize
    };
    let table_bytes = n_chunks
        .saturating_sub(1)
        .checked_mul(entry_size)
        .ok_or(WimError::Corrupt)?;
    if table_bytes > slice.len() {
        return Err(WimError::Corrupt);
    }
    let data_base = &slice[table_bytes..];

    let mut out = vec![0u8; orig_len];
    let mut prev_off = 0usize;
    for chunk_idx in 0..n_chunks {
        let next_off = if chunk_idx + 1 < n_chunks {
            let p = chunk_idx * entry_size;
            let v = if entry_size == 4 {
                u64::from(u32::from_le_bytes(slice[p..p + 4].try_into().unwrap()))
            } else {
                u64::from_le_bytes(slice[p..p + 8].try_into().unwrap())
            };
            usize::try_from(v).map_err(|_| WimError::Corrupt)?
        } else {
            data_base.len()
        };
        if next_off < prev_off || next_off > data_base.len() {
            return Err(WimError::Corrupt);
        }
        let comp = &data_base[prev_off..next_off];
        prev_off = next_off;

        let out_start = chunk_idx * chunk_size;
        let out_end = (out_start + chunk_size).min(orig_len);
        let dst = &mut out[out_start..out_end];

        if comp.len() == dst.len() {
            // Chunk stored verbatim when compression did not shrink it.
            dst.copy_from_slice(comp);
        } else {
            match compression {
                Compression::Lzx => {
                    lzx::decompress_chunk(comp, dst).map_err(|_| WimError::DecompressFailed)?;
                }
                Compression::Xpress => {
                    let got = decompress_buffer(
                        COMPRESSION_FORMAT_XPRESS_HUFF,
                        comp,
                        dst,
                        chunk_size as u32,
                    )
                    .map_err(|_| WimError::DecompressFailed)?;
                    if got != dst.len() {
                        return Err(WimError::DecompressFailed);
                    }
                }
                Compression::None => unreachable!(),
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn build_uncompressed_wim(files: &[(&str, &[u8])]) -> Vec<u8> {
        // Construct a minimal uncompressed WIM containing a flat directory
        // `Windows\System32\<name>` for unit testing without external fixtures.
        let mut blob = vec![0u8; WIM_HEADER_SIZE];
        blob[..8].copy_from_slice(WIM_MAGIC);
        blob[8..12].copy_from_slice(&(WIM_HEADER_SIZE as u32).to_le_bytes());
        blob[12..16].copy_from_slice(&0x0001_0D00u32.to_le_bytes());
        blob[16..20].copy_from_slice(&0u32.to_le_bytes()); // uncompressed
        blob[20..24].copy_from_slice(&32768u32.to_le_bytes());
        blob[40..42].copy_from_slice(&1u16.to_le_bytes());
        blob[42..44].copy_from_slice(&1u16.to_le_bytes());
        blob[44..48].copy_from_slice(&1u32.to_le_bytes());
        blob[0x78..0x7C].copy_from_slice(&1u32.to_le_bytes());

        let mut lookup_entries: Vec<([u8; 20], u64, u64)> = Vec::new();
        for (i, &(_name, content)) in files.iter().enumerate() {
            let off = blob.len() as u64;
            blob.extend_from_slice(content);
            let mut hash = [0u8; 20];
            hash[0] = (i + 1) as u8;
            hash[19] = 0xA5;
            lookup_entries.push((hash, off, content.len() as u64));
        }

        // Build metadata: 8-byte empty security block + root dirent + file dirents.
        let mut meta = vec![0u8; 8];
        let push_dirent =
            |buf: &mut Vec<u8>, name: &str, attrs: u32, subdir: u64, hash: [u8; 20]| {
                let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
                let raw_len = DIRENTRY_FIXED + utf16.len() + if utf16.is_empty() { 0 } else { 2 };
                let aligned = raw_len.next_multiple_of(8);
                let start = buf.len();
                buf.resize(start + aligned, 0);
                buf[start..start + 8].copy_from_slice(&(aligned as u64).to_le_bytes());
                buf[start + 8..start + 12].copy_from_slice(&attrs.to_le_bytes());
                buf[start + 16..start + 24].copy_from_slice(&subdir.to_le_bytes());
                buf[start + 0x40..start + 0x54].copy_from_slice(&hash);
                buf[start + 0x64..start + 0x66]
                    .copy_from_slice(&(utf16.len() as u16).to_le_bytes());
                buf[start + DIRENTRY_FIXED..start + DIRENTRY_FIXED + utf16.len()]
                    .copy_from_slice(&utf16);
            };

        // Root entry at offset 8 (length 104, + 8-byte terminator = children at 120).
        let children_off = 8 + DIRENTRY_FIXED.next_multiple_of(8) + 8;
        push_dirent(
            &mut meta,
            "",
            FILE_ATTRIBUTE_DIRECTORY,
            children_off as u64,
            [0; 20],
        );
        meta.extend_from_slice(&0u64.to_le_bytes());
        assert_eq!(meta.len(), children_off);
        for (i, &(name, content)) in files.iter().enumerate() {
            let hash = if content.is_empty() {
                [0u8; 20]
            } else {
                lookup_entries[i].0
            };
            push_dirent(&mut meta, name, 0x20, 0, hash);
        }
        meta.extend_from_slice(&0u64.to_le_bytes());

        let meta_off = blob.len() as u64;
        let meta_len = meta.len() as u64;
        blob.extend_from_slice(&meta);

        // Lookup table (50 bytes per entry).
        let ot_off = blob.len() as u64;
        for (hash, off, len) in &lookup_entries {
            let mut ent = [0u8; RESHDR_DISK_SIZE];
            ent[0..8].copy_from_slice(&len.to_le_bytes());
            ent[8..16].copy_from_slice(&off.to_le_bytes());
            ent[16..24].copy_from_slice(&len.to_le_bytes());
            ent[24..26].copy_from_slice(&1u16.to_le_bytes());
            ent[26..30].copy_from_slice(&1u32.to_le_bytes());
            ent[30..50].copy_from_slice(hash);
            blob.extend_from_slice(&ent);
        }
        // Add metadata entry in offset table too.
        let mut ment = [0u8; RESHDR_DISK_SIZE];
        let msf = meta_len | (u64::from(RESHDR_FLAG_METADATA) << 56);
        ment[0..8].copy_from_slice(&msf.to_le_bytes());
        ment[8..16].copy_from_slice(&meta_off.to_le_bytes());
        ment[16..24].copy_from_slice(&meta_len.to_le_bytes());
        blob.extend_from_slice(&ment);
        let ot_len = (blob.len() as u64) - ot_off;

        // Patch offset table & boot metadata headers.
        blob[0x30..0x38].copy_from_slice(&ot_len.to_le_bytes());
        blob[0x38..0x40].copy_from_slice(&ot_off.to_le_bytes());
        blob[0x40..0x48].copy_from_slice(&ot_len.to_le_bytes());
        blob[0x60..0x68].copy_from_slice(&msf.to_le_bytes());
        blob[0x68..0x70].copy_from_slice(&meta_off.to_le_bytes());
        blob[0x70..0x78].copy_from_slice(&meta_len.to_le_bytes());
        blob
    }

    #[test]
    fn uncompressed_wim_roundtrip_and_errors() {
        let img = build_uncompressed_wim(&[("hello.txt", b"hello wim"), ("empty.bin", b"")]);
        let wim = Wim::parse(&img).unwrap();
        assert_eq!(wim.compression, Compression::None);
        assert_eq!(wim.image_count, 1);
        assert_eq!(wim.boot_index, 1);
        assert_eq!(wim.resource_count(), 2);
        assert_eq!(wim.read_file("\\HELLO.TXT").unwrap(), b"hello wim");
        assert_eq!(wim.read_file("empty.bin").unwrap(), b"");
        assert_eq!(wim.read_file("missing.txt"), Err(WimError::NotFound));
        assert_eq!(wim.read_file("\\"), Err(WimError::NotFound));
        assert_eq!(Wim::parse(&img[..16]).err(), Some(WimError::TooSmall));
        let mut bad = img.clone();
        bad[0] = b'X';
        assert_eq!(Wim::parse(&bad).err(), Some(WimError::BadMagic));

        // Corrupt cb_size (< 208).
        let mut bad_cb = img.clone();
        bad_cb[8..12].copy_from_slice(&100u32.to_le_bytes());
        assert_eq!(Wim::parse(&bad_cb).err(), Some(WimError::Corrupt));

        // Unsupported compression flags (FLAG_COMPRESSION without LZX/XPRESS),
        // and invalid chunk_size for compressed WIM.
        let mut bad_comp = img.clone();
        bad_comp[16..20].copy_from_slice(&FLAG_COMPRESSION.to_le_bytes());
        assert_eq!(
            Wim::parse(&bad_comp).err(),
            Some(WimError::UnsupportedCompression)
        );
        let mut bad_chunk = img.clone();
        bad_chunk[16..20].copy_from_slice(&(FLAG_COMPRESSION | FLAG_COMPRESS_LZX).to_le_bytes());
        bad_chunk[20..24].copy_from_slice(&65536u32.to_le_bytes());
        assert_eq!(
            Wim::parse(&bad_chunk).err(),
            Some(WimError::UnsupportedCompression)
        );

        // Zero chunk_size on uncompressed WIM defaults to 32768; zero boot_metadata
        // falls back to `first_meta` in the offset table.
        let mut fallback = img.clone();
        fallback[20..24].copy_from_slice(&0u32.to_le_bytes());
        fallback[0x60..0x78].fill(0);
        let wim_fb = Wim::parse(&fallback).unwrap();
        assert_eq!(wim_fb.chunk_size, 32768);
        assert_eq!(wim_fb.read_file("hello.txt").unwrap(), b"hello wim");

        // Corrupt offset table length (not multiple of 50).
        let mut bad_ot = img.clone();
        bad_ot[0x30..0x38].copy_from_slice(&10u64.to_le_bytes());
        bad_ot[0x40..0x48].copy_from_slice(&10u64.to_le_bytes());
        assert_eq!(Wim::parse(&bad_ot).err(), Some(WimError::Corrupt));

        // Offset table out of bounds.
        let mut oob_ot = img.clone();
        oob_ot[0x38..0x40].copy_from_slice(&(img.len() as u64 + 100).to_le_bytes());
        assert_eq!(Wim::parse(&oob_ot).err(), Some(WimError::OutOfBounds));

        // Direct unit checks for `ResHdr::parse`, `security_block_end`, `eq_utf16le_ascii_ci`,
        // and multi-chunk / verbatim / error paths in `read_resource_raw`.
        assert!(ResHdr::parse(&[0u8; 23]).is_none());
        assert_eq!(security_block_end(&[0u8; 4]), Err(WimError::Corrupt));
        assert_eq!(
            security_block_end(&[20, 0, 0, 0, 0, 0, 0, 0]),
            Err(WimError::Corrupt)
        );
        assert_eq!(
            security_block_end(&[9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Ok(16)
        );
        assert!(!eq_utf16le_ascii_ci(&[0x00, 0x01], "a"));
        assert!(!eq_utf16le_ascii_ci(&[b'b', 0], "a"));

        // Opening a directory or traversing through a non-directory file returns NotFound.
        let mut with_dir = img.clone();
        let meta_off = u64::from_le_bytes(with_dir[0x68..0x70].try_into().unwrap()) as usize;
        // Mark first child ("hello.txt" at meta_off + 120) as a directory with subdir_offset = 0.
        with_dir[meta_off + 120 + 8..meta_off + 120 + 12]
            .copy_from_slice(&FILE_ATTRIBUTE_DIRECTORY.to_le_bytes());
        let wim_dir = Wim::parse(&with_dir).unwrap();
        assert_eq!(wim_dir.read_file("hello.txt"), Err(WimError::NotFound));
        assert_eq!(wim_dir.read_file("hello.txt\\sub"), Err(WimError::NotFound));

        // Compressed resource with verbatim chunk (comp.len() == dst.len()) and
        // multi-chunk chunk-offset table (2 chunks) + corrupt chunk table error paths.
        let mut multi_raw = Vec::new();
        multi_raw.extend_from_slice(&4u32.to_le_bytes()); // chunk 0 ends at 4
        multi_raw.extend_from_slice(b"ABCD"); // chunk 0 stored verbatim
        multi_raw.extend_from_slice(b"EF"); // chunk 1 stored verbatim
        let hdr_ok = ResHdr {
            size_in_wim: multi_raw.len() as u64,
            flags: RESHDR_FLAG_COMPRESSED,
            offset: 0,
            original_size: 6,
        };
        assert_eq!(
            read_resource_raw(&multi_raw, hdr_ok, Compression::Xpress, 4).unwrap(),
            b"ABCDEF"
        );
        // Truncated chunk table -> Corrupt; decreasing chunk offset -> Corrupt.
        let hdr_short = ResHdr {
            size_in_wim: 2,
            flags: RESHDR_FLAG_COMPRESSED,
            offset: 0,
            original_size: 8,
        };
        assert_eq!(
            read_resource_raw(&multi_raw, hdr_short, Compression::Xpress, 4),
            Err(WimError::Corrupt)
        );
        let bad_tbl = [10u32.to_le_bytes().as_slice(), b"ABCD"].concat();
        assert_eq!(
            read_resource_raw(
                &bad_tbl,
                ResHdr {
                    size_in_wim: bad_tbl.len() as u64,
                    flags: RESHDR_FLAG_COMPRESSED,
                    offset: 0,
                    original_size: 6
                },
                Compression::Xpress,
                4
            ),
            Err(WimError::Corrupt)
        );
        // Uncompressed resource with `size_in_wim < original_size` -> Corrupt.
        assert_eq!(
            read_resource_raw(
                &[1, 2],
                ResHdr {
                    size_in_wim: 2,
                    flags: 0,
                    offset: 0,
                    original_size: 4
                },
                Compression::None,
                4
            ),
            Err(WimError::Corrupt)
        );
        // Corrupt XPRESS stream -> DecompressFailed.
        assert_eq!(
            read_resource_raw(
                &[0xFF, 0xFF],
                ResHdr {
                    size_in_wim: 2,
                    flags: RESHDR_FLAG_COMPRESSED,
                    offset: 0,
                    original_size: 16
                },
                Compression::Xpress,
                32
            ),
            Err(WimError::DecompressFailed)
        );
        // Corrupt LZX stream -> DecompressFailed.
        assert_eq!(
            read_resource_raw(
                &[0x00, 0x00],
                ResHdr {
                    size_in_wim: 2,
                    flags: RESHDR_FLAG_COMPRESSED,
                    offset: 0,
                    original_size: 16
                },
                Compression::Lzx,
                32
            ),
            Err(WimError::DecompressFailed)
        );
    }

    #[test]
    fn sdi_plan_and_patch_roundtrip() {
        let mut sdi_img = vec![0u8; 0x4000];
        sdi_img[..8].copy_from_slice(sdi::SDI_MAGIC);
        // Entry 0: PART at 0x2000, len 0x1000
        let e0 = sdi::SDI_TOC_OFFSET;
        sdi_img[e0..e0 + 4].copy_from_slice(b"PART");
        sdi_img[e0 + 16..e0 + 24].copy_from_slice(&0x2000u64.to_le_bytes());
        sdi_img[e0 + 24..e0 + 32].copy_from_slice(&0x1000u64.to_le_bytes());
        // Entry 1: WIM at 0x4000, len 0
        let e1 = e0 + sdi::SDI_TOC_ENTRY_SIZE;
        sdi_img[e1..e1 + 3].copy_from_slice(b"WIM");
        sdi_img[e1 + 16..e1 + 24].copy_from_slice(&0x4000u64.to_le_bytes());

        let plan = sdi::plan_sdi_wim(&sdi_img, 123_456).unwrap();
        assert_eq!(plan.part_offset, 0x2000);
        assert_eq!(plan.part_size, 0x1000);
        assert_eq!(plan.wim_offset, 0x4000);
        assert_eq!(plan.total_size, 0x4000 + 123_456);
        sdi::patch_wim_size(&mut sdi_img, 123_456).unwrap();
        let wim_blob = sdi::find_blob(&sdi_img, b"WIM").unwrap();
        assert_eq!(wim_blob.size, 123_456);
    }

    #[test]
    fn xpress_huff_wim_roundtrip() {
        use nk_lib::rtl::compress::{COMPRESSION_FORMAT_XPRESS_HUFF, compress_buffer};
        let mut payload = Vec::new();
        for _ in 0..64 {
            payload.extend_from_slice(b"NK XPRESS-Huffman WIM test payload repeated!\n");
        }
        let mut comp = vec![0u8; payload.len() * 2 + 512];
        let outcome =
            compress_buffer(COMPRESSION_FORMAT_XPRESS_HUFF, &payload, &mut comp, 0).unwrap();
        let comp = &comp[..outcome.written];
        assert!(comp.len() < payload.len());

        // Build a 1-file XPRESS-compressed WIM.
        let mut img = build_uncompressed_wim(&[("xpress.txt", comp)]);
        // Enable COMPRESSION + XPRESS flags in header.
        let flags = FLAG_COMPRESSION | FLAG_COMPRESS_XPRESS;
        img[16..20].copy_from_slice(&flags.to_le_bytes());
        // Locate the lookup table entry for xpress.txt and mark it compressed with original_size = payload.len().
        let ot_off = u64::from_le_bytes(img[0x38..0x40].try_into().unwrap()) as usize;
        let sf = (comp.len() as u64) | (u64::from(RESHDR_FLAG_COMPRESSED) << 56);
        img[ot_off..ot_off + 8].copy_from_slice(&sf.to_le_bytes());
        img[ot_off + 16..ot_off + 24].copy_from_slice(&(payload.len() as u64).to_le_bytes());

        let wim = Wim::parse(&img).unwrap();
        assert_eq!(wim.compression, Compression::Xpress);
        assert_eq!(wim.read_file("XPRESS.TXT").unwrap(), payload);
    }

    #[test]
    fn lzx_uncompressed_block_and_error_paths() {
        // Construct a valid WIM LZX uncompressed block (type=3, default_size=0, len=6):
        // bits: 011 (type 3) + 0 (16-bit len) + 0000_0000_0000_0110 (len=6) = 20 bits ->
        // word 0 (16 bits): 0110_0000_0000_0000 = 0x6000
        // word 1 (16 bits): 0110_0000_0000_0000 = 0x6000 (4 bits len + 12 bits pad)
        // followed by R0=1, R1=1, R2=1 (12 bytes LE) + 6 raw payload bytes.
        let mut src = Vec::new();
        src.extend_from_slice(&0x6000u16.to_le_bytes());
        src.extend_from_slice(&0x6000u16.to_le_bytes());
        src.extend_from_slice(&1u32.to_le_bytes());
        src.extend_from_slice(&1u32.to_le_bytes());
        src.extend_from_slice(&1u32.to_le_bytes());
        src.extend_from_slice(b"NK-LZX");
        let mut out = [0u8; 6];
        lzx::decompress_chunk(&src, &mut out).unwrap();
        assert_eq!(&out, b"NK-LZX");

        // Error paths: invalid block type (0), oversized out (>32768), zero R0.
        let mut bad = [0u8; 4];
        assert!(lzx::decompress_chunk(&[0, 0], &mut bad).is_err());
        let mut huge = vec![0u8; 32769];
        assert!(lzx::decompress_chunk(&src, &mut huge).is_err());
        let mut zero_r = src.clone();
        zero_r[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert!(lzx::decompress_chunk(&zero_r, &mut out).is_err());
    }

    #[test]
    fn sdi_error_paths() {
        assert_eq!(
            sdi::find_blob(&[0u8; 16], b"PART"),
            Err(sdi::SdiError::TooSmall)
        );
        let mut bad = vec![0u8; 0x1000];
        assert_eq!(sdi::find_blob(&bad, b"PART"), Err(sdi::SdiError::BadMagic));
        bad[..8].copy_from_slice(sdi::SDI_MAGIC);
        assert_eq!(
            sdi::find_blob(&bad, b"PART"),
            Err(sdi::SdiError::MissingPart)
        );
        assert_eq!(
            sdi::find_blob(&bad, b"WIM"),
            Err(sdi::SdiError::MissingWimSlot)
        );
        // Truncated TOC (only 1 entry fits, doesn't match) -> hits `off + 64 > len` break.
        let mut short = vec![0u8; sdi::SDI_TOC_OFFSET + sdi::SDI_TOC_ENTRY_SIZE];
        short[..8].copy_from_slice(sdi::SDI_MAGIC);
        short[sdi::SDI_TOC_OFFSET..sdi::SDI_TOC_OFFSET + 4].copy_from_slice(b"BOOT");
        assert_eq!(
            sdi::find_blob(&short, b"PART"),
            Err(sdi::SdiError::MissingPart)
        );

        // `plan_sdi_wim`: PART with size 0 -> OutOfBounds; WIM overlapping PART -> OutOfBounds.
        let mut sdi_bad = vec![0u8; 0x3000];
        sdi_bad[..8].copy_from_slice(sdi::SDI_MAGIC);
        let e0 = sdi::SDI_TOC_OFFSET;
        let e1 = e0 + sdi::SDI_TOC_ENTRY_SIZE;
        sdi_bad[e0..e0 + 4].copy_from_slice(b"PART");
        sdi_bad[e0 + 16..e0 + 24].copy_from_slice(&0x2000u64.to_le_bytes());
        sdi_bad[e0 + 24..e0 + 32].copy_from_slice(&0u64.to_le_bytes()); // size == 0
        sdi_bad[e1..e1 + 3].copy_from_slice(b"WIM");
        sdi_bad[e1 + 16..e1 + 24].copy_from_slice(&0x2000u64.to_le_bytes());
        assert_eq!(
            sdi::plan_sdi_wim(&sdi_bad, 100),
            Err(sdi::SdiError::OutOfBounds)
        );
        // Now give PART size 0x1000 so part_end = 0x3000, while WIM offset = 0x2000 < part_end.
        sdi_bad[e0 + 24..e0 + 32].copy_from_slice(&0x1000u64.to_le_bytes());
        assert_eq!(
            sdi::plan_sdi_wim(&sdi_bad, 100),
            Err(sdi::SdiError::OutOfBounds)
        );
    }

    #[test]
    fn real_winre_wim_matches_wimlib_byte_for_byte_if_present() {
        let home = std::env::var("HOME").unwrap_or_default();
        let path = std::path::PathBuf::from(home).join(".cache/nk/winpe/Winre.wim");
        if !path.exists() {
            return;
        }
        let data = std::fs::read(&path).unwrap();
        let wim = Wim::parse(&data).unwrap();
        assert_eq!(wim.compression, Compression::Lzx);

        let files = [
            "\\Windows\\System32\\config\\SYSTEM",
            "\\Windows\\System32\\drivers\\ntfs.sys",
            "\\Windows\\System32\\drivers\\ramdisk.sys",
            "\\Windows\\System32\\drivers\\wimfsf.sys",
            "\\Windows\\System32\\drivers\\fbwf.sys",
            "\\Windows\\Boot\\DVD\\EFI\\boot.sdi",
        ];
        for f in files {
            let got = wim.read_file(f).unwrap();
            assert!(!got.is_empty(), "{f} should not be empty");
            // Cross-check against wimlib-imagex if installed on the host.
            let unix_path = f.replace('\\', "/");
            if let Ok(out) = std::process::Command::new("wimlib-imagex")
                .args([
                    "extract",
                    path.to_str().unwrap(),
                    "1",
                    &unix_path,
                    "--to-stdout",
                ])
                .output()
                && out.status.success()
            {
                assert_eq!(got.len(), out.stdout.len(), "length mismatch for {f}");
                assert_eq!(got, out.stdout, "byte mismatch for {f}");
            }
        }
        let sdi_bytes = wim
            .read_file("\\Windows\\Boot\\DVD\\EFI\\boot.sdi")
            .unwrap();
        let plan = sdi::plan_sdi_wim(&sdi_bytes, data.len() as u64).unwrap();
        assert_eq!(plan.part_offset, 0x2000);
        assert_eq!(plan.wim_offset, 0x306000);
    }

    #[test]
    fn corrupt_direntry_and_lzx_edge_cases_do_not_panic() {
        // Overflowing `off` and `len` in `parse_direntry` must return Corrupt, not panic.
        let mut meta = [0u8; 32];
        meta[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(parse_direntry(&meta, 0).err(), Some(WimError::Corrupt));
        assert_eq!(
            parse_direntry(&meta, usize::MAX - 2).err(),
            Some(WimError::Corrupt)
        );
        // LZX zero-length block (block_type=3, default_size=0, block_len=0) -> Corrupt.
        let mut out = [0u8; 4];
        // Bits: 011 (type 3) + 0 (non-default) + 16 zero bits (block_len=0)
        assert_eq!(
            lzx::decompress_chunk(&[0x00, 0x60, 0x00, 0x00], &mut out),
            Err(lzx::LzxError::Corrupt)
        );
        // LZX truncated uncompressed block (type 3, default_size=1, no R0/R1/R2) -> Truncated.
        assert_eq!(
            lzx::decompress_chunk(&[0x00, 0x70], &mut out),
            Err(lzx::LzxError::Truncated)
        );
    }
}
