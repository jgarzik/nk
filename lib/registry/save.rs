//! Serialize a [`Hive`] subtree into a Windows 10 REGF v1.5 hive file.
//!
//! Layout follows Windows' `_HBASE_BLOCK`, `_HBIN`, `_CM_KEY_NODE` (`nk`),
//! `_CM_KEY_VALUE` (`vk`), `_CM_KEY_HASH` (`lh`), `_CM_KEY_INDEX` (`ri`),
//! `_CM_KEY_SECURITY` (`sk`), and `_CM_BIG_DATA` (`db`). Every bin is a
//! 4 KiB multiple and cells never cross bin boundaries.

use crate::lib::registry::regf::{BASE_BLOCK, BIG_SEGMENT, KEY_SYM_LINK, checksum, lh_hash};
use crate::lib::registry::{Error, Hive, KeyId};
use alloc::vec::Vec;

const NIL: u32 = u32::MAX;
const PAGE: usize = 4096;
const HBIN_HEADER: usize = 32;
const KEY_HIVE_ENTRY: u16 = 0x04;
const KEY_COMP_NAME: u16 = 0x20;
const VALUE_COMP_NAME: u16 = 1;
const INLINE_FLAG: u32 = 0x8000_0000;
/// Maximum subkey entries per `lh` leaf so a single leaf cell stays under 4 KiB
/// (`4 + 4 + 500 * 8 = 4008 <= 4064`).
const MAX_LH_ENTRIES: usize = 500;
/// Maximum key depth matching Windows' 512-level registry limit.
const MAX_DEPTH: usize = 512;

/// Why saving a hive subtree failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveError {
    /// The root key or a traversed key could not be read.
    Tree(Error),
    /// Allocation failed while building the serialized hive.
    NoMemory,
    /// The hive exceeded 32-bit cell offsets or Windows' depth limit.
    TooLarge,
}

impl From<Error> for SaveError {
    fn from(e: Error) -> Self {
        Self::Tree(e)
    }
}

/// Multi-bin REGF `hbin` allocator.
///
/// Packs cells into 4 KiB-aligned `hbin` blocks without ever letting a cell
/// cross a bin boundary. If a single cell exceeds 4064 bytes (e.g., a 16344-byte
/// big-data segment), its bin is sized to the smallest 4 KiB multiple that fits
/// the header and cell.
struct BinBuilder {
    bins: Vec<u8>,
    /// Start offset of the currently open `hbin` in `bins`.
    bin_start: usize,
    /// End offset (exclusive) of the currently open `hbin` in `bins`.
    bin_end: usize,
    /// Next free cell offset inside the current `hbin`.
    cursor: usize,
}

impl BinBuilder {
    fn new() -> Result<Self, SaveError> {
        let mut b = Self {
            bins: Vec::new(),
            bin_start: 0,
            bin_end: 0,
            cursor: 0,
        };
        b.open_bin(PAGE)?;
        Ok(b)
    }

    fn seal_current_bin(&mut self) {
        if self.cursor < self.bin_end {
            let rem = self.bin_end - self.cursor;
            if rem >= 4 {
                self.bins[self.cursor..self.cursor + 4]
                    .copy_from_slice(&(rem as i32).to_le_bytes());
            }
            self.cursor = self.bin_end;
        }
    }

    fn open_bin(&mut self, min_size: usize) -> Result<(), SaveError> {
        self.seal_current_bin();
        let size = (min_size + PAGE - 1) & !(PAGE - 1);
        let start = self.bins.len();
        let end = start.checked_add(size).ok_or(SaveError::TooLarge)?;
        if u32::try_from(end).is_err() {
            return Err(SaveError::TooLarge);
        }
        self.bins
            .try_reserve(size)
            .map_err(|_| SaveError::NoMemory)?;
        self.bins.resize(end, 0);
        self.bins[start..start + 4].copy_from_slice(b"hbin");
        self.bins[start + 4..start + 8].copy_from_slice(&(start as u32).to_le_bytes());
        self.bins[start + 8..start + 12].copy_from_slice(&(size as u32).to_le_bytes());
        self.bin_start = start;
        self.bin_end = end;
        self.cursor = start + HBIN_HEADER;
        Ok(())
    }

    /// Allocate an 8-byte-aligned cell containing `data` and return its cell offset.
    fn alloc_cell(&mut self, data: &[u8]) -> Result<u32, SaveError> {
        let cell_size = data
            .len()
            .checked_add(4 + 7)
            .map(|n| n & !7)
            .ok_or(SaveError::TooLarge)?;
        let cell_i32 = i32::try_from(cell_size).map_err(|_| SaveError::TooLarge)?;
        let neg_size = cell_i32.checked_neg().ok_or(SaveError::TooLarge)?;
        let next_cursor = self
            .cursor
            .checked_add(cell_size)
            .ok_or(SaveError::TooLarge)?;
        if next_cursor > self.bin_end {
            let need = HBIN_HEADER
                .checked_add(cell_size)
                .ok_or(SaveError::TooLarge)?;
            self.open_bin(need)?;
        }
        let at = self.cursor;
        self.bins[at..at + 4].copy_from_slice(&neg_size.to_le_bytes());
        self.bins[at + 4..at + 4 + data.len()].copy_from_slice(data);
        self.cursor += cell_size;
        u32::try_from(at).map_err(|_| SaveError::TooLarge)
    }

    fn patch_u32(&mut self, cell: u32, field: usize, val: u32) {
        let at = cell as usize + 4 + field;
        self.bins[at..at + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        self.seal_current_bin();
        self.bins
    }
}

/// Deduplicated security descriptor (`sk`) table.
struct SkTable {
    entries: Vec<(Vec<u8>, u32, u32)>, // (bytes, cell, refcount)
}

impl SkTable {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn intern(&mut self, builder: &mut BinBuilder, sd: &[u8]) -> Result<u32, SaveError> {
        if sd.is_empty() {
            return Ok(NIL);
        }
        for (existing, cell, rc) in &mut self.entries {
            if existing.as_slice() == sd {
                *rc = rc.saturating_add(1);
                return Ok(*cell);
            }
        }
        let rec_len = 0x14usize.checked_add(sd.len()).ok_or(SaveError::TooLarge)?;
        let sd_len_u32 = u32::try_from(sd.len()).map_err(|_| SaveError::TooLarge)?;
        let mut record = Vec::new();
        record
            .try_reserve_exact(rec_len)
            .map_err(|_| SaveError::NoMemory)?;
        record.resize(rec_len, 0);
        record[..2].copy_from_slice(b"sk");
        // Flink, Blink, ReferenceCount patched at link_all().
        record[0x10..0x14].copy_from_slice(&sd_len_u32.to_le_bytes());
        record[0x14..].copy_from_slice(sd);
        let cell = builder.alloc_cell(&record)?;
        let mut copy = Vec::new();
        copy.try_reserve_exact(sd.len())
            .map_err(|_| SaveError::NoMemory)?;
        copy.extend_from_slice(sd);
        self.entries
            .try_reserve(1)
            .map_err(|_| SaveError::NoMemory)?;
        self.entries.push((copy, cell, 1));
        Ok(cell)
    }

    /// Wire all `sk` cells into a circular doubly-linked list and store final refcounts.
    fn link_all(&self, builder: &mut BinBuilder) {
        let n = self.entries.len();
        if n == 0 {
            return;
        }
        for (i, &(_, cell, rc)) in self.entries.iter().enumerate() {
            let flink = self.entries[(i + 1) % n].1;
            let blink = self.entries[(i + n - 1) % n].1;
            builder.patch_u32(cell, 0x04, flink);
            builder.patch_u32(cell, 0x08, blink);
            builder.patch_u32(cell, 0x0C, rc);
        }
    }
}

fn is_latin1(units: &[u16]) -> bool {
    units.iter().all(|&c| c <= 0xFF)
}

fn encode_name(units: &[u16]) -> Result<(bool, Vec<u8>), SaveError> {
    let mut out = Vec::new();
    if is_latin1(units) {
        out.try_reserve_exact(units.len())
            .map_err(|_| SaveError::NoMemory)?;
        out.extend(units.iter().map(|&c| c as u8));
        Ok((true, out))
    } else {
        out.try_reserve_exact(units.len() * 2)
            .map_err(|_| SaveError::NoMemory)?;
        for &u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
        Ok((false, out))
    }
}

fn write_value(
    builder: &mut BinBuilder,
    name: &[u16],
    kind: u32,
    data: &[u8],
) -> Result<u32, SaveError> {
    let (data_len_field, data_offset) = if data.len() <= 4 {
        let mut inline = [0u8; 4];
        inline[..data.len()].copy_from_slice(data);
        (
            (data.len() as u32) | INLINE_FLAG,
            u32::from_le_bytes(inline),
        )
    } else if data.len() > BIG_SEGMENT {
        let seg_count = data.len().div_ceil(BIG_SEGMENT);
        if u16::try_from(seg_count).is_err() {
            return Err(SaveError::TooLarge);
        }
        let mut seg_offsets = Vec::new();
        seg_offsets
            .try_reserve_exact(seg_count * 4)
            .map_err(|_| SaveError::NoMemory)?;
        for chunk in data.chunks(BIG_SEGMENT) {
            let cell = builder.alloc_cell(chunk)?;
            seg_offsets.extend_from_slice(&cell.to_le_bytes());
        }
        let seg_list_cell = builder.alloc_cell(&seg_offsets)?;
        let mut db = [0u8; 8];
        db[..2].copy_from_slice(b"db");
        db[2..4].copy_from_slice(&(seg_count as u16).to_le_bytes());
        db[4..8].copy_from_slice(&seg_list_cell.to_le_bytes());
        let db_cell = builder.alloc_cell(&db)?;
        (
            u32::try_from(data.len()).map_err(|_| SaveError::TooLarge)?,
            db_cell,
        )
    } else {
        let data_cell = builder.alloc_cell(data)?;
        (data.len() as u32, data_cell)
    };

    let (compressed, name_bytes) = encode_name(name)?;
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| SaveError::TooLarge)?;
    let mut vk = Vec::new();
    vk.try_reserve_exact(0x14 + name_bytes.len())
        .map_err(|_| SaveError::NoMemory)?;
    vk.extend_from_slice(b"vk");
    vk.extend_from_slice(&name_len.to_le_bytes());
    vk.extend_from_slice(&data_len_field.to_le_bytes());
    vk.extend_from_slice(&data_offset.to_le_bytes());
    vk.extend_from_slice(&kind.to_le_bytes());
    let flags: u16 = if compressed && !name_bytes.is_empty() {
        VALUE_COMP_NAME
    } else {
        0
    };
    vk.extend_from_slice(&flags.to_le_bytes());
    vk.extend_from_slice(&0u16.to_le_bytes()); // spare
    vk.extend_from_slice(&name_bytes);
    builder.alloc_cell(&vk)
}

fn write_lh_leaf(builder: &mut BinBuilder, items: &[(u32, u32)]) -> Result<u32, SaveError> {
    let count = u16::try_from(items.len()).map_err(|_| SaveError::TooLarge)?;
    let mut rec = Vec::new();
    rec.try_reserve_exact(4 + items.len() * 8)
        .map_err(|_| SaveError::NoMemory)?;
    rec.extend_from_slice(b"lh");
    rec.extend_from_slice(&count.to_le_bytes());
    for &(cell, hash) in items {
        rec.extend_from_slice(&cell.to_le_bytes());
        rec.extend_from_slice(&hash.to_le_bytes());
    }
    builder.alloc_cell(&rec)
}

fn write_subkey_index(builder: &mut BinBuilder, items: &[(u32, u32)]) -> Result<u32, SaveError> {
    if items.is_empty() {
        return Ok(NIL);
    }
    if items.len() <= MAX_LH_ENTRIES {
        return write_lh_leaf(builder, items);
    }
    let mut leaves = Vec::new();
    for chunk in items.chunks(MAX_LH_ENTRIES) {
        let leaf = write_lh_leaf(builder, chunk)?;
        leaves.try_reserve(1).map_err(|_| SaveError::NoMemory)?;
        leaves.push(leaf);
    }
    let count = u16::try_from(leaves.len()).map_err(|_| SaveError::TooLarge)?;
    let mut ri = Vec::new();
    ri.try_reserve_exact(4 + leaves.len() * 4)
        .map_err(|_| SaveError::NoMemory)?;
    ri.extend_from_slice(b"ri");
    ri.extend_from_slice(&count.to_le_bytes());
    for leaf in leaves {
        ri.extend_from_slice(&leaf.to_le_bytes());
    }
    builder.alloc_cell(&ri)
}

/// Write a single `nk` cell (without subkeys wired yet) and return its cell offset.
fn write_key_node(
    hive: &Hive,
    key: KeyId,
    parent_cell: u32,
    is_root: bool,
    builder: &mut BinBuilder,
    sks: &mut SkTable,
) -> Result<(u32, u32), SaveError> {
    let info = hive.info(key)?;
    let is_link = hive.is_link(key)?;
    let sd = hive.security(key)?;
    let (compressed, name_bytes) = encode_name(info.name)?;
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| SaveError::TooLarge)?;
    let class_len = u16::try_from(info.class.len()).map_err(|_| SaveError::TooLarge)?;

    let mut flags: u16 = 0;
    if is_root {
        flags |= KEY_HIVE_ENTRY;
    }
    if is_link {
        flags |= KEY_SYM_LINK;
    }
    if compressed {
        flags |= KEY_COMP_NAME;
    }

    // Reserve `nk` cell first so the root key lands at offset 0x20.
    let mut nk = Vec::new();
    nk.try_reserve_exact(0x4C + name_bytes.len())
        .map_err(|_| SaveError::NoMemory)?;
    nk.resize(0x4C, 0);
    nk[..2].copy_from_slice(b"nk");
    nk[0x02..0x04].copy_from_slice(&flags.to_le_bytes());
    nk[0x04..0x0C].copy_from_slice(&info.last_write.to_le_bytes());
    nk[0x10..0x14].copy_from_slice(&parent_cell.to_le_bytes());
    // Subkey count/list patched after children are written.
    for nil_off in [0x1C, 0x20, 0x28, 0x2C, 0x30] {
        nk[nil_off..nil_off + 4].copy_from_slice(&NIL.to_le_bytes());
    }
    nk[0x34..0x38].copy_from_slice(&(info.max_name_len.min(u32::from(u16::MAX))).to_le_bytes());
    nk[0x38..0x3C].copy_from_slice(&info.max_class_len.to_le_bytes());
    nk[0x3C..0x40].copy_from_slice(&info.max_value_name_len.to_le_bytes());
    nk[0x40..0x44].copy_from_slice(&info.max_value_data_len.to_le_bytes());
    nk[0x48..0x4A].copy_from_slice(&name_len.to_le_bytes());
    nk[0x4A..0x4C].copy_from_slice(&class_len.to_le_bytes());
    nk.extend_from_slice(&name_bytes);
    let nk_cell = builder.alloc_cell(&nk)?;

    // Class cell
    if !info.class.is_empty() {
        let class_cell = builder.alloc_cell(info.class)?;
        builder.patch_u32(nk_cell, 0x30, class_cell);
    }

    // Security descriptor (`sk`)
    let sk_cell = sks.intern(builder, sd)?;
    if sk_cell != NIL {
        builder.patch_u32(nk_cell, 0x2C, sk_cell);
    }

    // Values
    let value_count = info.values;
    if value_count > 0 {
        let mut val_list = Vec::new();
        val_list
            .try_reserve_exact(value_count as usize * 4)
            .map_err(|_| SaveError::NoMemory)?;
        for idx in 0..value_count {
            let Some((vname, vkind, vdata)) = hive.value_at(key, idx as usize)? else {
                break;
            };
            let vk_cell = write_value(builder, vname, vkind, vdata)?;
            val_list.extend_from_slice(&vk_cell.to_le_bytes());
        }
        let vl_cell = builder.alloc_cell(&val_list)?;
        builder.patch_u32(nk_cell, 0x24, (val_list.len() / 4) as u32);
        builder.patch_u32(nk_cell, 0x28, vl_cell);
    }

    let name_hash = lh_hash(info.name.iter().copied());
    Ok((nk_cell, name_hash))
}

struct Frame {
    key: KeyId,
    cell: u32,
    next_child: u32,
    child_count: u32,
    children: Vec<(u32, u32)>, // (cell, lh_hash)
}

/// Serialize the subtree rooted at `root` into a clean REGF v1.5 binary image
/// with `PrimarySequence == SecondarySequence == sequence`.
///
/// If `sequence == 0`, sequence `1` is used.
pub fn save(hive: &Hive, root: KeyId, sequence: u32) -> Result<Vec<u8>, SaveError> {
    let seq = if sequence == 0 { 1 } else { sequence };
    let root_info = hive.info(root)?;
    let root_time = root_info.last_write;

    let mut builder = BinBuilder::new()?;
    let mut sks = SkTable::new();

    let (root_cell, _) = write_key_node(hive, root, NIL, true, &mut builder, &mut sks)?;

    let mut stack: Vec<Frame> = Vec::new();
    stack.try_reserve(16).map_err(|_| SaveError::NoMemory)?;
    stack.push(Frame {
        key: root,
        cell: root_cell,
        next_child: 0,
        child_count: root_info.subkeys,
        children: Vec::new(),
    });

    while let Some(top) = stack.last_mut() {
        if top.next_child < top.child_count {
            let idx = top.next_child;
            top.next_child = top.next_child.checked_add(1).ok_or(SaveError::TooLarge)?;
            let parent_key = top.key;
            let parent_cell = top.cell;
            let Some(child_key) = hive.subkey(parent_key, idx as usize)? else {
                continue;
            };
            // A volatile key, and so all below it, lives in memory only.
            if hive.is_volatile(child_key)? {
                continue;
            }
            if stack.len() >= MAX_DEPTH {
                return Err(SaveError::TooLarge);
            }
            let child_info = hive.info(child_key)?;
            let (child_cell, child_hash) =
                write_key_node(hive, child_key, parent_cell, false, &mut builder, &mut sks)?;
            // Record child in parent's list (in Hive's sorted enumeration order).
            if let Some(parent_frame) = stack.last_mut() {
                parent_frame
                    .children
                    .try_reserve(1)
                    .map_err(|_| SaveError::NoMemory)?;
                parent_frame.children.push((child_cell, child_hash));
            }
            if child_info.subkeys > 0 {
                stack.try_reserve(1).map_err(|_| SaveError::NoMemory)?;
                stack.push(Frame {
                    key: child_key,
                    cell: child_cell,
                    next_child: 0,
                    child_count: child_info.subkeys,
                    children: Vec::new(),
                });
            }
        } else if let Some(frame) = stack.pop()
            && !frame.children.is_empty()
        {
            let list_cell = write_subkey_index(&mut builder, &frame.children)?;
            let child_len = u32::try_from(frame.children.len()).map_err(|_| SaveError::TooLarge)?;
            builder.patch_u32(frame.cell, 0x14, child_len);
            builder.patch_u32(frame.cell, 0x1C, list_cell);
        }
    }

    sks.link_all(&mut builder);
    let bins = builder.finish();
    let bins_len = u32::try_from(bins.len()).map_err(|_| SaveError::TooLarge)?;
    let total_len = BASE_BLOCK
        .checked_add(bins.len())
        .ok_or(SaveError::TooLarge)?;

    let mut file = Vec::new();
    file.try_reserve_exact(total_len)
        .map_err(|_| SaveError::NoMemory)?;
    file.resize(BASE_BLOCK, 0);
    file[0x00..0x04].copy_from_slice(b"regf");
    file[0x04..0x08].copy_from_slice(&seq.to_le_bytes());
    file[0x08..0x0C].copy_from_slice(&seq.to_le_bytes());
    file[0x0C..0x14].copy_from_slice(&root_time.to_le_bytes());
    file[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // MajorVersion = 1
    file[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes()); // MinorVersion = 5
    file[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes()); // FileType = primary
    file[0x20..0x24].copy_from_slice(&1u32.to_le_bytes()); // FileFormat = direct memory load
    file[0x24..0x28].copy_from_slice(&root_cell.to_le_bytes());
    file[0x28..0x2C].copy_from_slice(&bins_len.to_le_bytes());
    file[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes()); // ClusteringFactor = 1
    let sum = checksum(&file[..BASE_BLOCK]);
    file[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
    file.extend_from_slice(&bins);
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lib::registry::import;
    use crate::lib::registry::regf::Regf;
    use crate::lib::registry::writer::{big_data, sample, w};

    fn snapshot_tree(hive: &Hive, key: KeyId, indent: usize, out: &mut Vec<alloc::string::String>) {
        let info = hive.info(key).unwrap();
        let mut line = alloc::format!(
            "{:indent$}{} class={:?} time={:#x} sd={:?} link={}",
            "",
            alloc::string::String::from_utf16(info.name).unwrap(),
            info.class,
            info.last_write,
            hive.security(key).unwrap(),
            hive.is_link(key).unwrap(),
        );
        for (name, kind, data) in (0..).map_while(|i| hive.value_at(key, i).unwrap()) {
            let name = alloc::string::String::from_utf16(name).unwrap();
            if data.len() > 16 {
                line += &alloc::format!(" {name}={kind}:{}B", data.len());
            } else {
                line += &alloc::format!(" {name}={kind}:{data:?}");
            }
        }
        out.push(line);
        for sub in (0..).map_while(|i| hive.subkey(key, i).unwrap()) {
            snapshot_tree(hive, sub, indent + 1, out);
        }
    }

    #[test]
    fn roundtrip_sample_hive_with_big_data_links_and_sd() {
        let (writer, cells) = sample();
        let orig_bytes = writer.finish(cells.root);

        let mut h1 = Hive::new();
        let r1 = h1.root().unwrap();
        h1.create(r1, &w("Machine")).unwrap();
        let (sys1, _) = h1.create(r1, &w("Machine\\System")).unwrap();
        import(&mut h1, sys1, &Regf::parse(&orig_bytes).unwrap()).unwrap();

        let saved = save(&h1, sys1, 7).unwrap();
        let parsed = Regf::parse(&saved).unwrap();
        assert_eq!(u32::from_le_bytes(saved[4..8].try_into().unwrap()), 7);
        assert_eq!(u32::from_le_bytes(saved[8..12].try_into().unwrap()), 7);

        let mut h2 = Hive::new();
        let r2 = h2.root().unwrap();
        h2.create(r2, &w("Machine")).unwrap();
        let (sys2, _) = h2.create(r2, &w("Machine\\System")).unwrap();
        import(&mut h2, sys2, &parsed).unwrap();

        let mut s1 = Vec::new();
        let mut s2 = Vec::new();
        snapshot_tree(&h1, sys1, 0, &mut s1);
        snapshot_tree(&h2, sys2, 0, &mut s2);
        assert_eq!(s1, s2);
        assert_eq!(h2.value(sys2, &w("big")).unwrap().2, big_data());
    }

    #[test]
    fn roundtrip_many_subkeys_uses_ri_index() {
        let mut h1 = Hive::new();
        let r1 = h1.root().unwrap();
        let (mnt1, _) = h1.create(r1, &w("Test")).unwrap();
        for i in 0..600u32 {
            let name = w(&alloc::format!("Key_{i:04}"));
            let (k, _) = h1.create(mnt1, &name).unwrap();
            h1.set_value(k, &w("Id"), 4, &i.to_le_bytes()).unwrap();
        }
        let saved = save(&h1, mnt1, 2).unwrap();
        let parsed = Regf::parse(&saved).unwrap();
        let mut h2 = Hive::new();
        let r2 = h2.root().unwrap();
        let (mnt2, _) = h2.create(r2, &w("Test")).unwrap();
        import(&mut h2, mnt2, &parsed).unwrap();
        assert_eq!(h2.info(mnt2).unwrap().subkeys, 600);
        let k599 = h2.open(mnt2, &w("Key_0599")).unwrap();
        assert_eq!(h2.value(k599, &w("Id")).unwrap().2, &599u32.to_le_bytes());
    }

    #[test]
    fn roundtrip_system_hiv_fixture() {
        let fixture_path: std::path::PathBuf = [
            env!("CARGO_MANIFEST_DIR"),
            "..",
            "target",
            "fixtures",
            "system.hiv",
        ]
        .iter()
        .collect();
        if !fixture_path.exists() {
            return;
        }
        let orig = std::fs::read(&fixture_path).unwrap();
        let mut h1 = Hive::new();
        let r1 = h1.root().unwrap();
        h1.create(r1, &w("Machine")).unwrap();
        let (sys1, _) = h1.create(r1, &w("Machine\\System")).unwrap();
        import(&mut h1, sys1, &Regf::parse(&orig).unwrap()).unwrap();

        let saved = save(&h1, sys1, 3).unwrap();
        let parsed = Regf::parse(&saved).unwrap();

        let mut h2 = Hive::new();
        let r2 = h2.root().unwrap();
        h2.create(r2, &w("Machine")).unwrap();
        let (sys2, _) = h2.create(r2, &w("Machine\\System")).unwrap();
        import(&mut h2, sys2, &parsed).unwrap();

        let mut s1 = Vec::new();
        let mut s2 = Vec::new();
        snapshot_tree(&h1, sys1, 0, &mut s1);
        snapshot_tree(&h2, sys2, 0, &mut s2);
        assert_eq!(s1, s2);
    }

    #[test]
    fn save_handles_edge_cases_and_errors() {
        // Deleted root converts Tree Error into SaveError::Tree.
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (gone, _) = h.create(root, &w("Gone")).unwrap();
        h.delete(gone).unwrap();
        assert_eq!(save(&h, gone, 1), Err(SaveError::Tree(Error::Deleted)));

        // Sequence 0 defaults to 1, multiple distinct + shared SDs link properly,
        // and non-Latin1 key/value names round-trip cleanly.
        let (mnt, _) = h.create(root, &w("Mount")).unwrap();
        let (a, _) = h.create(mnt, &w("Alpha")).unwrap();
        let (b, _) = h.create(mnt, &w("\u{03B1}\u{03B2}")).unwrap();
        let (c, _) = h.create(mnt, &w("Gamma")).unwrap();
        h.set_security(a, &[1, 2, 3, 4]).unwrap();
        h.set_security(b, &[5, 6, 7, 8]).unwrap();
        h.set_security(c, &[1, 2, 3, 4]).unwrap();
        h.set_value(b, &w("\u{043A}\u{043B}"), 4, &9u32.to_le_bytes())
            .unwrap();
        let saved = save(&h, mnt, 0).unwrap();
        assert_eq!(u32::from_le_bytes(saved[4..8].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(saved[8..12].try_into().unwrap()), 1);
        assert!(Regf::parse(&saved).is_ok());

        // Empty subkey list yields NIL.
        let mut bb = BinBuilder::new().unwrap();
        assert_eq!(write_subkey_index(&mut bb, &[]), Ok(NIL));

        // Exceeding MAX_DEPTH returns SaveError::TooLarge.
        let mut deep = Hive::new();
        let dr = deep.root().unwrap();
        let (top, _) = deep.create(dr, &w("Top")).unwrap();
        let mut cur = top;
        for _ in 0..=MAX_DEPTH {
            let (next, _) = deep.create(cur, &w("N")).unwrap();
            cur = next;
        }
        assert_eq!(save(&deep, top, 1), Err(SaveError::TooLarge));
    }

    #[test]
    fn volatile_keys_are_not_saved() {
        let mut hive = Hive::new();
        let root = hive.root().unwrap();
        let (top, _) = hive.create(root, &w("Top")).unwrap();
        hive.create(top, &w("Kept")).unwrap();
        let (gone, _) = hive.create_with(top, &w("Gone"), true).unwrap();
        hive.create_with(gone, &w("Below"), true).unwrap();
        let (only, _) = hive.create(top, &w("OnlyVolatile")).unwrap();
        hive.create_with(only, &w("Gone"), true).unwrap();

        let saved = save(&hive, top, 1).unwrap();
        let mut back = Hive::new();
        let back_root = back.root().unwrap();
        let (into, _) = back.create(back_root, &w("Top")).unwrap();
        import(&mut back, into, &Regf::parse(&saved).unwrap()).unwrap();
        assert!(back.open(into, &w("Kept")).is_ok());
        assert_eq!(back.open(into, &w("Gone")), Err(Error::NotFound));
        let only_back = back.open(into, &w("OnlyVolatile")).unwrap();
        assert_eq!(back.info(only_back).unwrap().subkeys, 0);
    }
}
