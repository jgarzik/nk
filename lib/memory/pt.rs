//! Four-level page tables with 4 KiB pages.
//!
//! x86-64 and arm64 (4 KiB granule, 48-bit addresses) share the same tree
//! shape: four levels of 512 entries. Only the entry encoding differs, and
//! that is the [`Arch`] trait. Both encodings live here so the host tests
//! cover both.
//!
//! Levels are numbered from the leaf: level 0 maps 4 KiB pages, level 1
//! 2 MiB, level 2 1 GiB, level 3 is the root table.

use crate::lib::memory::PAGE_SIZE;
use crate::lib::memory::addr::{Pa, PageCount, Pfn};

/// Memory caching attribute for a page-table mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cache {
    /// Normal write-back cacheable memory (x86-64 PAT0, arm64 Normal WB).
    Cached,
    /// Write-combining memory (x86-64 PAT1 = WC, arm64 Normal Non-Cacheable).
    /// Used for linear framebuffers and streaming MMIO writes.
    WriteCombine,
    /// Strongly uncached / device memory (x86-64 PAT3 = UC, arm64 Device nGnRnE).
    Uncached,
}

/// Value NK programs into x86-64 `IA32_PAT` (MSR `0x277`) on every processor:
/// - PAT0 (`PWT=0, PCD=0`): `0x06` (WB)
/// - PAT1 (`PWT=1, PCD=0`): `0x01` (WC)
/// - PAT2 (`PWT=0, PCD=1`): `0x07` (UC-)
/// - PAT3 (`PWT=1, PCD=1`): `0x00` (UC)
///
/// Entries 4..7 mirror 0..3 so the `PAT` bit behaves identically at 4 KiB and
/// huge-page levels.
#[cfg_attr(target_arch = "aarch64", allow(dead_code, reason = "x86-64's"))]
pub const IA32_PAT_VALUE: u64 = 0x0007_0106_0007_0106;

/// What a mapping allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prot {
    pub write: bool,
    pub exec: bool,
    /// Accessible from user mode (ring 3 on x86-64, EL0 on arm64).
    /// User mappings are never global and on arm64 are always PXN.
    pub user: bool,
    /// Memory caching attribute (`Cached`, `WriteCombine`, or `Uncached`).
    pub cache: Cache,
}

impl Prot {
    pub const RO: Self = Self {
        write: false,
        exec: false,
        user: false,
        cache: Cache::Cached,
    };
    pub const RW: Self = Self {
        write: true,
        exec: false,
        user: false,
        cache: Cache::Cached,
    };
    #[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
    pub const RX: Self = Self {
        write: false,
        exec: true,
        user: false,
        cache: Cache::Cached,
    };
    pub const RWX: Self = Self {
        write: true,
        exec: true,
        user: false,
        cache: Cache::Cached,
    };
    pub const USER_RO: Self = Self {
        write: false,
        exec: false,
        user: true,
        cache: Cache::Cached,
    };
    pub const USER_RW: Self = Self {
        write: true,
        exec: false,
        user: true,
        cache: Cache::Cached,
    };
    pub const USER_RX: Self = Self {
        write: false,
        exec: true,
        user: true,
        cache: Cache::Cached,
    };
    pub const USER_RWX: Self = Self {
        write: true,
        exec: true,
        user: true,
        cache: Cache::Cached,
    };
    #[allow(dead_code, reason = "the loader maps firmware's memory with it")]
    pub const WC: Self = Self {
        write: true,
        exec: false,
        user: false,
        cache: Cache::WriteCombine,
    };
    pub const DEVICE: Self = Self {
        write: true,
        exec: false,
        user: false,
        cache: Cache::Uncached,
    };
}

/// Page-table entry encoding for one architecture.
pub trait Arch {
    /// Entry pointing at a next-level table at physical address `pa` (kernel-only).
    fn table(&self, pa: Pa) -> u64;
    /// Entry pointing at a next-level table at physical address `pa`, allowing
    /// user-mode walks beneath it when `user` is true.
    fn table_for(&self, pa: Pa, user: bool) -> u64 {
        let _ = user;
        self.table(pa)
    }
    /// Bit(s) OR'd onto an existing intermediate table entry when a user
    /// mapping is placed beneath it.
    fn user_table_bit(&self) -> u64 {
        0
    }
    /// Bit(s) cleared on a leaf entry when mapped in the low half so a
    /// non-user low-half mapping is never treated as global across address
    /// space switches.
    fn global_bit(&self) -> u64 {
        0
    }
    /// Entry mapping `pa` at `level` (0 = 4 KiB, 1 = 2 MiB, 2 = 1 GiB).
    fn leaf(&self, pa: Pa, level: u8, prot: Prot) -> u64;
    fn present(&self, entry: u64) -> bool;
    /// True if a present entry at `level` maps memory rather than a table.
    fn is_leaf(&self, entry: u64, level: u8) -> bool;
    /// True if a leaf entry lets the kernel write what it maps.
    fn writable(&self, entry: u64) -> bool;
    /// True if the page's logical protection allows writes (including pages
    /// temporarily write-protected by software write-watch tracking on arm64).
    fn logical_writable(&self, entry: u64) -> bool {
        self.writable(entry)
    }
    /// True if a leaf entry is accessible from user mode.
    fn user(&self, entry: u64) -> bool;
    /// True if a valid leaf entry allows instruction execution (NX/UXN clear).
    fn executable(&self, entry: u64) -> bool;
    /// Software-available bit on a valid leaf PTE marking copy-on-write.
    fn cow_bit(&self) -> u64;
    /// True if what a valid 4 KiB leaf entry maps may have been written
    /// through it since the entry was made or last [`cleaned`](Self::clean).
    fn dirty(&self, entry: u64) -> bool;
    /// The entry with its record of writes cleared.
    fn clean(&self, entry: u64) -> u64;
    /// True if this valid leaf entry is armed for software write-watch faults.
    fn is_write_watch_armed(&self, entry: u64) -> bool {
        let _ = entry;
        false
    }
    /// Arm write-watch tracking on a valid leaf entry: clears the hardware
    /// dirty bit on x86-64, or sets software write-protection (`AP_RO | WW`)
    /// on writable arm64 pages.
    fn arm_write_watch(&self, entry: u64) -> u64 {
        self.clean(entry)
    }
    /// Disarm software write-watch protection after recording a write fault.
    fn disarm_write_watch(&self, entry: u64) -> u64 {
        entry
    }
    /// Physical address held in a present entry.
    fn addr(&self, entry: u64) -> Pa {
        Pa::new(entry & 0x0000_FFFF_FFFF_F000)
    }
    /// Memory caching attribute encoded in a present leaf entry.
    fn cache(&self, entry: u64) -> Cache;
    /// Return a present leaf entry at `level` with its memory caching
    /// attribute updated to `cache`.
    fn set_cache(&self, entry: u64, level: u8, cache: Cache) -> u64;
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code, reason = "x86-64's"))]
pub struct X86_64;

impl Arch for X86_64 {
    fn table(&self, pa: Pa) -> u64 {
        pa.raw() | 0b11 // present, writable; leaf entries carry the real protection
    }

    fn table_for(&self, pa: Pa, user: bool) -> u64 {
        pa.raw() | if user { 0b111 } else { 0b11 }
    }

    fn user_table_bit(&self) -> u64 {
        1 << 2
    }

    fn global_bit(&self) -> u64 {
        1 << 8
    }

    fn leaf(&self, pa: Pa, level: u8, prot: Prot) -> u64 {
        const PRESENT: u64 = 1;
        const WRITE: u64 = 1 << 1;
        const USER: u64 = 1 << 2;
        const HUGE: u64 = 1 << 7;
        const GLOBAL: u64 = 1 << 8;
        const NX: u64 = 1 << 63;
        // PAT index selection (matches `IA32_PAT_VALUE`):
        // - PAT0 (PWT=0, PCD=0): WB
        // - PAT1 (PWT=1, PCD=0): WC (`WriteCombine`)
        // - PAT3 (PWT=1, PCD=1): UC (`Uncached`)
        const WRITE_COMBINE: u64 = 1 << 3;
        const UNCACHED: u64 = 1 << 3 | 1 << 4;
        let mut e = pa.raw() | PRESENT;
        if prot.user {
            e |= USER;
        } else {
            e |= GLOBAL;
        }
        match prot.cache {
            Cache::Cached => {}
            Cache::WriteCombine => e |= WRITE_COMBINE,
            Cache::Uncached => e |= UNCACHED,
        }
        if prot.write {
            e |= WRITE;
        }
        if level > 0 {
            e |= HUGE;
        }
        if !prot.exec {
            e |= NX;
        }
        e
    }

    fn present(&self, entry: u64) -> bool {
        entry & 1 != 0
    }

    fn is_leaf(&self, entry: u64, level: u8) -> bool {
        level == 0 || entry & (1 << 7) != 0
    }

    fn writable(&self, entry: u64) -> bool {
        entry & (1 << 1) != 0
    }

    fn user(&self, entry: u64) -> bool {
        entry & (1 << 2) != 0
    }

    fn executable(&self, entry: u64) -> bool {
        entry & (1 << 63) == 0
    }

    fn cow_bit(&self) -> u64 {
        crate::lib::memory::pte::X64_COW_BIT
    }

    /// The processor sets the dirty bit (6) on the first write.
    fn dirty(&self, entry: u64) -> bool {
        entry & (1 << 6) != 0
    }

    fn clean(&self, entry: u64) -> u64 {
        entry & !(1 << 6)
    }

    fn cache(&self, entry: u64) -> Cache {
        // Matches `leaf` + `IA32_PAT_VALUE`:
        // PWT=0, PCD=0 => WB (`Cached`); PWT=1, PCD=0 => WC; PCD=1 => UC.
        match (entry >> 3) & 3 {
            0 => Cache::Cached,
            1 => Cache::WriteCombine,
            _ => Cache::Uncached,
        }
    }

    fn set_cache(&self, entry: u64, level: u8, cache: Cache) -> u64 {
        const PWT: u64 = 1 << 3;
        const PCD: u64 = 1 << 4;
        let pat_bit = if level == 0 { 1 << 7 } else { 1 << 12 };
        let cleared = entry & !(PWT | PCD | pat_bit);
        match cache {
            Cache::Cached => cleared,
            Cache::WriteCombine => cleared | PWT,
            Cache::Uncached => cleared | PWT | PCD,
        }
    }
}

/// arm64 stage-1 EL1 encoding. The memory-attribute indices depend on what
/// `MAIR_EL1` holds, which the loader inherits from firmware.
#[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
pub struct Aarch64 {
    pub mair_normal: u8,
    pub mair_wc: u8,
    pub mair_device: u8,
}

/// What `MAIR_EL1`, as firmware left it, lacks.
#[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MairError {
    /// No attribute for write-back cacheable normal memory.
    NoNormal,
    /// No attribute for device memory.
    NoDevice,
}

/// `MAIR` attribute encodings.
#[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
const ATTR_NORMAL_WB: u8 = 0xFF;
#[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
const ATTR_NORMAL_NC: u8 = 0x44;
#[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
const ATTR_DEVICE_NGNRNE: u8 = 0x00;
#[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
const ATTR_DEVICE_NGNRE: u8 = 0x04;

impl Aarch64 {
    /// Find the attribute indices to use in a `MAIR_EL1` value that is
    /// someone else's to define: its eight bytes are attributes 0 to 7.
    /// Normal memory is write-back cacheable; write-combining uses normal
    /// non-cacheable (`0x44`) when present, else falls back to device memory;
    /// device memory is the strictest kind the register offers (nGnRnE, else
    /// nGnRE).
    #[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
    pub fn from_mair(mair: u64) -> Result<Self, MairError> {
        let find = |attr: u8| mair.to_le_bytes().iter().position(|&a| a == attr);
        let normal = find(ATTR_NORMAL_WB).ok_or(MairError::NoNormal)?;
        let device = find(ATTR_DEVICE_NGNRNE)
            .or_else(|| find(ATTR_DEVICE_NGNRE))
            .ok_or(MairError::NoDevice)?;
        let wc = find(ATTR_NORMAL_NC).unwrap_or(device);
        Ok(Self {
            mair_normal: normal as u8,
            mair_wc: wc as u8,
            mair_device: device as u8,
        })
    }
}

impl Arch for Aarch64 {
    fn table(&self, pa: Pa) -> u64 {
        pa.raw() | 0b11
    }

    fn leaf(&self, pa: Pa, level: u8, prot: Prot) -> u64 {
        const VALID: u64 = 1;
        const PAGE: u64 = 1 << 1; // at level 0; clear means "block" above it
        const AP_USER: u64 = 1 << 6;
        const AP_RO: u64 = 1 << 7;
        const SH_INNER: u64 = 3 << 8;
        const AF: u64 = 1 << 10;
        const NG: u64 = 1 << 11;
        const PXN: u64 = 1 << 53;
        const UXN: u64 = 1 << 54;
        let (index, shareable) = match prot.cache {
            Cache::Cached => (self.mair_normal, true),
            Cache::WriteCombine => (self.mair_wc, self.mair_wc != self.mair_device),
            Cache::Uncached => (self.mair_device, false),
        };
        let mut e = pa.raw() | VALID | AF | (u64::from(index) << 2);
        if level == 0 {
            e |= PAGE;
        }
        if shareable {
            e |= SH_INNER;
        }
        if !prot.write {
            e |= AP_RO;
        }
        if prot.user {
            e |= AP_USER | NG | PXN;
            if !prot.exec {
                e |= UXN;
            }
        } else {
            e |= UXN;
            if !prot.exec {
                e |= PXN;
            }
        }
        e
    }

    fn present(&self, entry: u64) -> bool {
        entry & 1 != 0
    }

    fn is_leaf(&self, entry: u64, level: u8) -> bool {
        level == 0 || entry & 0b10 == 0
    }

    fn writable(&self, entry: u64) -> bool {
        // AP[2]: read-only.
        entry & (1 << 7) == 0
    }

    fn logical_writable(&self, entry: u64) -> bool {
        self.writable(entry) || (entry & crate::lib::memory::pte::ARM64_WW_BIT) != 0
    }

    fn user(&self, entry: u64) -> bool {
        // AP[1]: EL0 access permitted.
        entry & (1 << 6) != 0
    }

    fn executable(&self, entry: u64) -> bool {
        if self.user(entry) {
            entry & (1 << 54) == 0
        } else {
            entry & (1 << 53) == 0
        }
    }

    fn cow_bit(&self) -> u64 {
        crate::lib::memory::pte::ARM64_COW_BIT
    }

    /// NK does not turn on the processor's dirty-state management, so
    /// nothing records a write: a writable entry counts as written,
    /// which may write a clean page out but never loses a dirty one.
    /// Pages armed with `AP_RO | ARM64_WW_BIT` have `AP_RO` set and
    /// therefore report `dirty == false` until a write fault disarms them.
    fn dirty(&self, entry: u64) -> bool {
        self.writable(entry)
    }

    fn clean(&self, entry: u64) -> u64 {
        entry
    }

    fn is_write_watch_armed(&self, entry: u64) -> bool {
        (entry & crate::lib::memory::pte::ARM64_WW_BIT) != 0
    }

    fn arm_write_watch(&self, entry: u64) -> u64 {
        if self.writable(entry) {
            entry | (1 << 7) | crate::lib::memory::pte::ARM64_WW_BIT
        } else {
            entry
        }
    }

    fn disarm_write_watch(&self, entry: u64) -> u64 {
        entry & !((1 << 7) | crate::lib::memory::pte::ARM64_WW_BIT)
    }

    fn cache(&self, entry: u64) -> Cache {
        let idx = ((entry >> 2) & 7) as u8;
        if idx == self.mair_normal {
            Cache::Cached
        } else if idx == self.mair_device {
            Cache::Uncached
        } else {
            Cache::WriteCombine
        }
    }

    fn set_cache(&self, entry: u64, _level: u8, cache: Cache) -> u64 {
        const ATTR_MASK: u64 = 7 << 2;
        const SH_MASK: u64 = 3 << 8;
        const SH_INNER: u64 = 3 << 8;
        let (index, shareable) = match cache {
            Cache::Cached => (self.mair_normal, true),
            Cache::WriteCombine => (self.mair_wc, self.mair_wc != self.mair_device),
            Cache::Uncached => (self.mair_device, false),
        };
        let mut e = (entry & !(ATTR_MASK | SH_MASK)) | (u64::from(index) << 2);
        if shareable {
            e |= SH_INNER;
        }
        e
    }
}

/// Storage for page tables: allocates them and reads/writes their entries
/// by physical address.
pub trait TableMem {
    /// A new, zeroed table. Returns its physical address.
    fn alloc_table(&mut self) -> Option<Pa>;
    fn read(&self, table: Pa, index: usize) -> u64;
    fn write(&mut self, table: Pa, index: usize, entry: u64);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// No memory for an intermediate table.
    NoMemory,
    /// The address is already mapped (possibly by a larger page).
    AlreadyMapped,
    /// Address or length not aligned to the page size used.
    Unaligned,
    /// The address is not mapped (or outside the managed range).
    Unmapped,
}

fn index(va: u64, level: u8) -> usize {
    ((va >> (12 + 9 * u32::from(level))) & 0x1FF) as usize
}

pub fn level_size(level: u8) -> u64 {
    PAGE_SIZE << (9 * u32::from(level))
}

/// Map one page of `level_size(level)` bytes at `va` to `pa`.
pub fn map(
    mem: &mut impl TableMem,
    arch: &impl Arch,
    root: Pa,
    va: u64,
    pa: Pa,
    level: u8,
    prot: Prot,
) -> Result<(), MapError> {
    let size = level_size(level);
    if level > 2 || !va.is_multiple_of(size) || !pa.is_aligned(size) {
        return Err(MapError::Unaligned);
    }
    let mut table = root;
    for l in (level + 1..=3).rev() {
        let idx = index(va, l);
        let e = mem.read(table, idx);
        table = if !arch.present(e) {
            let next = mem.alloc_table().ok_or(MapError::NoMemory)?;
            mem.write(table, idx, arch.table_for(next, prot.user));
            next
        } else if arch.is_leaf(e, l) {
            return Err(MapError::AlreadyMapped);
        } else {
            if prot.user {
                let upgraded = e | arch.user_table_bit();
                if upgraded != e {
                    mem.write(table, idx, upgraded);
                }
            }
            arch.addr(e)
        };
    }
    let idx = index(va, level);
    if arch.present(mem.read(table, idx)) {
        return Err(MapError::AlreadyMapped);
    }
    let mut leaf = arch.leaf(pa, level, prot);
    // Never mark a low-half mapping global: CR3 switches must invalidate it.
    if va >> 63 == 0 {
        leaf &= !arch.global_bit();
    }
    mem.write(table, idx, leaf);
    Ok(())
}

/// Map `len` bytes at `va` to `pa`, using pages up to `max_level` in size
/// wherever alignment allows.
#[allow(
    clippy::too_many_arguments,
    reason = "a mapping is this many independent facts"
)]
pub fn map_range(
    mem: &mut impl TableMem,
    arch: &impl Arch,
    root: Pa,
    mut va: u64,
    mut pa: Pa,
    len: u64,
    max_level: u8,
    prot: Prot,
) -> Result<(), MapError> {
    if !(va | pa.raw() | len).is_multiple_of(PAGE_SIZE) {
        return Err(MapError::Unaligned);
    }
    let end = va + len;
    while va < end {
        let level = (0..=max_level.min(2))
            .rev()
            .find(|&l| (va | pa.raw()).is_multiple_of(level_size(l)) && end - va >= level_size(l))
            .unwrap_or(0);
        map(mem, arch, root, va, pa, level, prot)?;
        let step = level_size(level);
        va += step;
        pa = Pa::new(pa.raw() + step);
    }
    Ok(())
}

/// The physical address `va` maps to, if any.
pub fn translate(mem: &impl TableMem, arch: &impl Arch, root: Pa, va: u64) -> Option<Pa> {
    lookup(mem, arch, root, va).map(|(pa, _)| pa)
}

/// The physical address `va` maps to, if any, and whether the mapping
/// may be written: the leaf entry's protection, which is where `map`
/// puts it.
pub fn lookup(mem: &impl TableMem, arch: &impl Arch, root: Pa, va: u64) -> Option<(Pa, bool)> {
    lookup_prot(mem, arch, root, va).map(|(pa, prot)| (pa, prot.write))
}

/// The physical address `va` maps to, if any, together with its decoded leaf
/// [`Prot`] (write, exec, user, and cache attributes).
pub fn lookup_prot(mem: &impl TableMem, arch: &impl Arch, root: Pa, va: u64) -> Option<(Pa, Prot)> {
    let mut table = root;
    for l in (0..=3u8).rev() {
        let e = mem.read(table, index(va, l));
        if !arch.present(e) {
            return None;
        }
        if l < 3 && arch.is_leaf(e, l) {
            let mask = level_size(l) - 1;
            let pa = Pa::new((arch.addr(e).raw() & !mask) | (va & mask));
            let prot = Prot {
                write: arch.writable(e),
                exec: arch.executable(e),
                user: arch.user(e),
                cache: arch.cache(e),
            };
            return Some((pa, prot));
        }
        table = arch.addr(e);
    }
    None
}

/// The physical address of the table of 4 KiB entries that covers
/// `va`, made (with the tables above it) if it is not there yet. For a
/// region whose entries the caller edits directly.
pub fn leaf_table(
    mem: &mut impl TableMem,
    arch: &impl Arch,
    root: Pa,
    va: u64,
) -> Result<Pa, MapError> {
    leaf_table_for(mem, arch, root, va, false)
}

/// As [`leaf_table`], allowing user-mode walks through intermediate
/// tables when `user` is true.
pub fn leaf_table_for(
    mem: &mut impl TableMem,
    arch: &impl Arch,
    root: Pa,
    va: u64,
    user: bool,
) -> Result<Pa, MapError> {
    let mut table = root;
    for l in (1..=3u8).rev() {
        let idx = index(va, l);
        let e = mem.read(table, idx);
        table = if !arch.present(e) {
            let next = mem.alloc_table().ok_or(MapError::NoMemory)?;
            mem.write(table, idx, arch.table_for(next, user));
            next
        } else if arch.is_leaf(e, l) {
            return Err(MapError::AlreadyMapped);
        } else {
            if user {
                let upgraded = e | arch.user_table_bit();
                if upgraded != e {
                    mem.write(table, idx, upgraded);
                }
            }
            arch.addr(e)
        };
    }
    Ok(table)
}

/// The memory caching attribute of the present mapping covering `va`, if any.
#[cfg(any(test, feature = "selftest"))]
pub fn lookup_cache(mem: &impl TableMem, arch: &impl Arch, root: Pa, va: u64) -> Option<Cache> {
    let mut table = root;
    for l in (0..=3u8).rev() {
        let e = mem.read(table, index(va, l));
        if !arch.present(e) {
            return None;
        }
        if l < 3 && arch.is_leaf(e, l) {
            return Some(arch.cache(e));
        }
        table = arch.addr(e);
    }
    None
}

/// Split any 1 GiB or 2 MiB leaf entry covering `va` down to a 4 KiB leaf table,
/// preserving exact translations and protections for every sibling page.
/// Calls `on_publish` after populating each new child table and before installing
/// its descriptor into the parent table. Returns `Ok(None)` if `va` is unmapped,
/// or `Ok(Some((leaf_table_pa, did_split)))` on success.
pub fn split_to_4k(
    mem: &mut impl TableMem,
    arch: &impl Arch,
    root: Pa,
    va: u64,
    mut on_publish: impl FnMut(),
) -> Result<Option<(Pa, bool)>, MapError> {
    let mut table = root;
    let mut split = false;
    for l in (1..=3u8).rev() {
        let idx = index(va, l);
        let e = mem.read(table, idx);
        if !arch.present(e) {
            return Ok(None);
        }
        if l < 3 && arch.is_leaf(e, l) {
            let child_level = l - 1;
            let step = level_size(child_level);
            let base_pa = arch.addr(e).align_down(level_size(l));
            let prot = Prot {
                write: arch.writable(e),
                exec: arch.executable(e),
                user: arch.user(e),
                cache: arch.cache(e),
            };
            let child = mem.alloc_table().ok_or(MapError::NoMemory)?;
            let low_half = va >> 63 == 0;
            for i in 0..512usize {
                let mut child_entry = arch.leaf(
                    Pa::new(base_pa.raw() + (i as u64) * step),
                    child_level,
                    prot,
                );
                if low_half {
                    child_entry &= !arch.global_bit();
                }
                mem.write(child, i, child_entry);
            }
            on_publish();
            mem.write(table, idx, arch.table_for(child, prot.user));
            table = child;
            split = true;
        } else {
            table = arch.addr(e);
        }
    }
    Ok(Some((table, split)))
}

/// Update the memory caching attribute of the 4 KiB page at `va` to `cache`,
/// splitting any enclosing 1 GiB or 2 MiB block mapping on demand.
/// Returns `Ok(None)` if `va` is unmapped, else `Ok(Some((old_cache, did_split)))`.
pub fn set_page_cache(
    mem: &mut impl TableMem,
    arch: &impl Arch,
    root: Pa,
    va: u64,
    cache: Cache,
    on_publish: impl FnMut(),
) -> Result<Option<(Cache, bool)>, MapError> {
    if !va.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::Unaligned);
    }
    let Some((leaf_table, did_split)) = split_to_4k(mem, arch, root, va, on_publish)? else {
        return Ok(None);
    };
    let idx = index(va, 0);
    let e = mem.read(leaf_table, idx);
    if !arch.present(e) {
        return Ok(None);
    }
    let old = arch.cache(e);
    if old != cache {
        mem.write(leaf_table, idx, arch.set_cache(e, 0, cache));
    }
    Ok(Some((old, did_split)))
}

/// Ensure the 4 KiB page at `va` is split down to level 0 if its current write
/// permission differs from `writable`, without modifying any leaf permissions.
///
/// Returns `Ok(None)` if `va` is unmapped, `Ok(Some(false))` if `va` already
/// has `writable` (never splitting or allocating) or was already a 4 KiB leaf,
/// and `Ok(Some(true))` if an enclosing 1 GiB / 2 MiB block was split.
///
/// Pairing a first pass of [`prepare_page_writable`] with a second pass of
/// [`set_page_writable`] makes multi-page range updates atomic on OOM without
/// needing permission rollback.
pub fn prepare_page_writable(
    mem: &mut impl TableMem,
    arch: &impl Arch,
    root: Pa,
    va: u64,
    writable: bool,
    on_publish: impl FnMut(),
) -> Result<Option<bool>, MapError> {
    if !va.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::Unaligned);
    }
    let Some((_, cur)) = lookup_prot(mem, arch, root, va) else {
        return Ok(None);
    };
    if cur.write == writable {
        return Ok(Some(false));
    }
    let Some((_, did_split)) = split_to_4k(mem, arch, root, va, on_publish)? else {
        return Ok(None);
    };
    Ok(Some(did_split))
}

/// Update the write permission of the 4 KiB page at `va` to `writable`,
/// splitting any enclosing 1 GiB or 2 MiB block mapping on demand while
/// preserving its output address, execute permission, user bit, and caching
/// attribute. If the mapping already has `writable`, returns
/// `Ok(Some((writable, false)))` immediately without splitting or allocating
/// page tables. Returns `Ok(None)` if `va` is unmapped, else
/// `Ok(Some((old_writable, did_split)))`.
pub fn set_page_writable(
    mem: &mut impl TableMem,
    arch: &impl Arch,
    root: Pa,
    va: u64,
    writable: bool,
    on_publish: impl FnMut(),
) -> Result<Option<(bool, bool)>, MapError> {
    if !va.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::Unaligned);
    }
    let Some((_, cur)) = lookup_prot(mem, arch, root, va) else {
        return Ok(None);
    };
    if cur.write == writable {
        return Ok(Some((writable, false)));
    }
    let Some((leaf_table, did_split)) = split_to_4k(mem, arch, root, va, on_publish)? else {
        return Ok(None);
    };
    let idx = index(va, 0);
    let e = mem.read(leaf_table, idx);
    if !arch.present(e) {
        return Ok(None);
    }
    let old = arch.writable(e);
    if old != writable {
        let pa = arch.addr(e);
        let prot = Prot {
            write: writable,
            exec: arch.executable(e),
            user: arch.user(e),
            cache: arch.cache(e),
        };
        let mut updated = arch.leaf(pa, 0, prot);
        if va >> 63 == 0 {
            updated &= !arch.global_bit();
        }
        mem.write(leaf_table, idx, updated);
    }
    Ok(Some((old, did_split)))
}

/// Failure modes for [`CacheOverrides::acquire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheOverrideError {
    /// A frame in the range is already overridden with a different cache type
    /// or reached the reference-count ceiling.
    Conflict,
    /// Allocation failure while reserving table storage.
    NoMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheOverrideEntry {
    pfn: Pfn,
    cache: Cache,
    refs: u32,
}

/// Fallible, refcounted table of active non-WB direct-map cache-attribute
/// overrides on RAM frames.
pub struct CacheOverrides {
    entries: alloc::vec::Vec<CacheOverrideEntry>,
}

impl Default for CacheOverrides {
    fn default() -> Self {
        Self::new()
    }
}

impl CacheOverrides {
    pub const fn new() -> Self {
        Self {
            entries: alloc::vec::Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    pub fn get(&self, pfn: Pfn) -> Option<Cache> {
        let idx = self.entries.binary_search_by_key(&pfn, |e| e.pfn).ok()?;
        Some(self.entries[idx].cache)
    }

    /// Acquire a `cache` override for `[first_pfn, first_pfn + pages)`.
    /// Atomic on error: conflicts, OOM, or `on_activate` failure leave the
    /// table unchanged and invoke `on_rollback(pfn)` for every frame that had
    /// already been activated before the failure.
    pub fn try_acquire<E>(
        &mut self,
        first_pfn: Pfn,
        pages: PageCount,
        cache: Cache,
        mut on_activate: impl FnMut(Pfn) -> Result<(), E>,
        mut on_rollback: impl FnMut(Pfn),
    ) -> Result<bool, CacheOverrideError> {
        if cache == Cache::Cached || pages.is_zero() {
            return Ok(false);
        }
        let _end = first_pfn
            .checked_add(pages)
            .ok_or(CacheOverrideError::Conflict)?;
        let mut new_entries = 0usize;
        for pfn in first_pfn.range(pages) {
            match self.entries.binary_search_by_key(&pfn, |e| e.pfn) {
                Ok(idx) => {
                    let e = self.entries[idx];
                    if e.cache != cache || e.refs == u32::MAX {
                        return Err(CacheOverrideError::Conflict);
                    }
                }
                Err(_) => new_entries += 1,
            }
        }
        self.entries
            .try_reserve(new_entries)
            .map_err(|_| CacheOverrideError::NoMemory)?;
        let mut any_activated = false;
        let mut done = 0u64;
        for pfn in first_pfn.range(pages) {
            match self.entries.binary_search_by_key(&pfn, |e| e.pfn) {
                Ok(idx) => {
                    self.entries[idx].refs += 1;
                    done += 1;
                }
                Err(idx) => {
                    if on_activate(pfn).is_err() {
                        self.release(first_pfn, PageCount::new(done), &mut on_rollback);
                        return Err(CacheOverrideError::NoMemory);
                    }
                    self.entries.insert(
                        idx,
                        CacheOverrideEntry {
                            pfn,
                            cache,
                            refs: 1,
                        },
                    );
                    any_activated = true;
                    done += 1;
                }
            }
        }
        Ok(any_activated)
    }

    /// Acquire a `cache` override with an infallible activation hook.
    #[cfg(test)]
    pub fn acquire(
        &mut self,
        first_pfn: Pfn,
        pages: PageCount,
        cache: Cache,
        mut on_activate: impl FnMut(Pfn),
    ) -> Result<(), CacheOverrideError> {
        self.try_acquire(
            first_pfn,
            pages,
            cache,
            |pfn| {
                on_activate(pfn);
                Ok::<(), ()>(())
            },
            |_| {},
        )?;
        Ok(())
    }

    /// Release one reference for each frame in `[first_pfn, first_pfn + pages)`.
    /// Calls `on_restore(pfn)` for each frame whose refcount reaches zero.
    pub fn release(&mut self, first_pfn: Pfn, pages: PageCount, mut on_restore: impl FnMut(Pfn)) {
        if pages.is_zero() {
            return;
        }
        for pfn in first_pfn.range(pages) {
            if let Ok(idx) = self.entries.binary_search_by_key(&pfn, |e| e.pfn) {
                if self.entries[idx].refs <= 1 {
                    self.entries.remove(idx);
                    on_restore(pfn);
                } else {
                    self.entries[idx].refs -= 1;
                }
            }
        }
    }

    /// When empty with retained heap capacity, swap out the empty backing buffer
    /// so the caller can drop it outside its spin lock.
    pub fn take_empty(&mut self) -> Option<Self> {
        (self.entries.is_empty() && self.entries.capacity() > 0).then(|| Self {
            entries: core::mem::take(&mut self.entries),
        })
    }
}

/// Remove the 4 KiB mapping at `va`. Returns the physical page it mapped.
/// Intermediate tables are kept. The caller flushes the TLB.
pub fn unmap(mem: &mut impl TableMem, arch: &impl Arch, root: Pa, va: u64) -> Option<Pa> {
    let mut table = root;
    for l in (1..=3u8).rev() {
        let e = mem.read(table, index(va, l));
        if !arch.present(e) || arch.is_leaf(e, l) {
            return None;
        }
        table = arch.addr(e);
    }
    let e = mem.read(table, index(va, 0));
    if !arch.present(e) {
        return None;
    }
    mem.write(table, index(va, 0), 0);
    Some(arch.addr(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn pa(v: u64) -> Pa {
        Pa::new(v)
    }

    #[test]
    fn a_leaf_table_is_the_one_map_fills() {
        let mut mem = Mem::default();
        let root = mem.root();
        let va = 0xFFFF_F980_0020_0000;
        let leaf = leaf_table(&mut mem, &X86_64, root, va).unwrap();
        assert_eq!(
            leaf_table(&mut mem, &X86_64, root, va + 0x1F_F000),
            Ok(leaf)
        );
        map(
            &mut mem,
            &X86_64,
            root,
            va + 0x3000,
            pa(0x7000),
            0,
            Prot::RW,
        )
        .unwrap();
        let e = mem.read(leaf, 3);
        assert_eq!(X86_64.addr(e), pa(0x7000));
        assert!(!X86_64.dirty(e));
        assert!(X86_64.dirty(e | 1 << 6));
        assert_eq!(X86_64.clean(e | 1 << 6), e);
        assert_ne!(
            leaf_table(&mut mem, &X86_64, root, va + 0x20_0000),
            Ok(leaf)
        );
        let arm = Aarch64 {
            mair_normal: 0,
            mair_wc: 2,
            mair_device: 1,
        };
        assert!(arm.dirty(arm.leaf(pa(0x7000), 0, Prot::RW)));
        assert!(!arm.dirty(arm.leaf(pa(0x7000), 0, Prot::RO)));
    }

    /// Tables kept in a map keyed by fake physical address.
    #[derive(Default)]
    struct Mem {
        tables: HashMap<Pa, [u64; 512]>,
        limit: Option<usize>,
    }

    impl Mem {
        fn root(&mut self) -> Pa {
            self.alloc_table().unwrap()
        }
    }

    impl TableMem for Mem {
        fn alloc_table(&mut self) -> Option<Pa> {
            if self.limit.is_some_and(|l| self.tables.len() >= l) {
                return None;
            }
            let p = pa(0x10_0000 + 0x1000 * self.tables.len() as u64);
            self.tables.insert(p, [0; 512]);
            Some(p)
        }
        fn read(&self, table: Pa, index: usize) -> u64 {
            self.tables[&table][index]
        }
        fn write(&mut self, table: Pa, index: usize, entry: u64) {
            self.tables.get_mut(&table).unwrap()[index] = entry;
        }
    }

    const ARM: Aarch64 = Aarch64 {
        mair_normal: 3,
        mair_wc: 1,
        mair_device: 0,
    };
    const KVA: u64 = 0xFFFF_F800_0000_0000;

    #[test]
    fn a_lookup_says_whether_the_mapping_may_be_written() {
        fn check(arch: &impl Arch) {
            let mut m = Mem::default();
            let root = m.root();
            for (i, prot) in [Prot::RO, Prot::RW, Prot::RX, Prot::RWX, Prot::DEVICE]
                .into_iter()
                .enumerate()
            {
                let small = KVA + 0x1000 * i as u64;
                let large = KVA + 0x4000_0000 + 0x20_0000 * i as u64;
                map(&mut m, arch, root, small, pa(0x20_5000), 0, prot).unwrap();
                map(&mut m, arch, root, large, pa(0x4000_0000), 1, prot).unwrap();
                assert_eq!(
                    lookup(&m, arch, root, small + 0x123),
                    Some((pa(0x20_5123), prot.write))
                );
                assert_eq!(
                    lookup(&m, arch, root, large + 0x12_3456),
                    Some((pa(0x4012_3456), prot.write))
                );
            }
            assert_eq!(lookup(&m, arch, root, KVA + 0x8000), None);
        }
        check(&X86_64);
        check(&ARM);
    }

    #[test]
    fn map_translate_unmap_4k() {
        let mut m = Mem::default();
        let root = m.root();
        map(
            &mut m,
            &X86_64,
            root,
            KVA + 0x3000,
            pa(0x20_5000),
            0,
            Prot::RW,
        )
        .unwrap();
        assert_eq!(m.tables.len(), 4, "root plus three intermediate tables");
        assert_eq!(
            translate(&m, &X86_64, root, KVA + 0x3123),
            Some(pa(0x20_5123))
        );
        assert_eq!(translate(&m, &X86_64, root, KVA + 0x4000), None);
        assert_eq!(
            unmap(&mut m, &X86_64, root, KVA + 0x3000),
            Some(pa(0x20_5000))
        );
        assert_eq!(translate(&m, &X86_64, root, KVA + 0x3000), None);
        assert_eq!(unmap(&mut m, &X86_64, root, KVA + 0x3000), None);
    }

    #[test]
    fn double_map_is_refused() {
        let mut m = Mem::default();
        let root = m.root();
        map(
            &mut m,
            &ARM,
            root,
            0x4000_0000,
            pa(0x4000_0000),
            1,
            Prot::RW,
        )
        .unwrap();
        assert_eq!(
            map(&mut m, &ARM, root, 0x4000_0000, Pa::ZERO, 1, Prot::RW),
            Err(MapError::AlreadyMapped)
        );
        // A 4 KiB page inside an existing 2 MiB block.
        assert_eq!(
            map(&mut m, &ARM, root, 0x4000_1000, Pa::ZERO, 0, Prot::RW),
            Err(MapError::AlreadyMapped)
        );
    }

    #[test]
    fn unaligned_and_oom() {
        let mut m = Mem::default();
        let root = m.root();
        assert_eq!(
            map(&mut m, &X86_64, root, 0x1234, Pa::ZERO, 0, Prot::RW),
            Err(MapError::Unaligned)
        );
        assert_eq!(
            map(&mut m, &X86_64, root, 0x20_0000, pa(0x1000), 1, Prot::RW),
            Err(MapError::Unaligned)
        );
        assert_eq!(
            map_range(&mut m, &X86_64, root, 0, Pa::ZERO, 0x1001, 2, Prot::RW),
            Err(MapError::Unaligned)
        );
        m.limit = Some(2);
        assert_eq!(
            map(&mut m, &X86_64, root, 0, Pa::ZERO, 0, Prot::RW),
            Err(MapError::NoMemory)
        );
    }

    #[test]
    fn range_uses_large_pages_where_aligned() {
        let mut m = Mem::default();
        let root = m.root();
        // 4 KiB head, 2 MiB middle, 4 KiB tail.
        let (va, len) = (0x1FF000, 0x1000 + 0x20_0000 + 0x2000);
        map_range(&mut m, &X86_64, root, va, pa(va), len, 1, Prot::RW).unwrap();
        for off in [0, 0x1000, 0x10_0000, 0x20_1000, 0x20_2000] {
            assert_eq!(
                translate(&m, &X86_64, root, va + off + 5),
                Some(pa(va + off + 5))
            );
        }
        assert_eq!(translate(&m, &X86_64, root, va + len), None);
        // root, one L2, one L1, two L0 tables (head and tail); the middle is a block.
        assert_eq!(m.tables.len(), 5);
        // 1 GiB pages when allowed.
        let mut g = Mem::default();
        let root = g.root();
        map_range(&mut g, &X86_64, root, 0, Pa::ZERO, 2 << 30, 2, Prot::RW).unwrap();
        assert_eq!(g.tables.len(), 2);
        assert_eq!(
            translate(&g, &X86_64, root, 0x7FFF_FFFF),
            Some(pa(0x7FFF_FFFF))
        );
    }

    #[test]
    fn x86_entry_bits() {
        let a = X86_64;
        assert_eq!(a.leaf(pa(0x5000), 0, Prot::RW), 0x5000 | 0x103 | 1 << 63);
        assert_eq!(a.leaf(pa(0x5000), 0, Prot::RX), 0x5000 | 0x101);
        assert_eq!(
            a.leaf(pa(0x20_0000), 1, Prot::RO),
            0x20_0000 | 0x181 | 1 << 63
        );
        assert_eq!(a.table(pa(0x7000)), 0x7003);
        assert!(
            a.is_leaf(a.leaf(pa(0x20_0000), 1, Prot::RW), 1) && !a.is_leaf(a.table(pa(0x7000)), 1)
        );
        assert_eq!(
            a.addr(a.leaf(pa(0x1_2345_6000), 0, Prot::RO)),
            pa(0x1_2345_6000)
        );
    }

    fn indices(mair: u64) -> Result<(u8, u8), MairError> {
        Aarch64::from_mair(mair).map(|a| (a.mair_normal, a.mair_device))
    }

    #[test]
    fn mair_indices_are_found_wherever_firmware_put_them() {
        // EDK2's value: device, non-cacheable, write-through, write-back.
        assert_eq!(indices(0xFFBB_4400), Ok((3, 0)));
        // The other way round, and in the top bytes.
        assert_eq!(indices(0xBB44_00FF), Ok((0, 1)));
        assert_eq!(indices(0xFF00_4444_4444_4444), Ok((7, 6)));
        // Listed twice: the lower index.
        assert_eq!(indices(0x00FF_00FF_4444_4444), Ok((4, 5)));
    }

    #[test]
    fn the_strictest_device_attribute_is_preferred() {
        // nGnRE at index 0, nGnRnE at index 2: the latter, though later.
        assert_eq!(indices(0x4444_4444_FF00_4404), Ok((3, 2)));
        // Only nGnRE on offer.
        assert_eq!(indices(0x4444_4444_44FF_4404), Ok((2, 0)));
    }

    #[test]
    fn a_mair_without_what_nk_needs_is_refused() {
        // Device memory but only non-cacheable normal memory.
        assert_eq!(indices(0x4444_4444_4444_4400), Err(MairError::NoNormal));
        // Normal memory but no device attribute NK knows.
        assert_eq!(indices(0xFFFF_FFFF_FFFF_FFFF), Err(MairError::NoDevice));
        assert_eq!(indices(0x4444_4444_4444_08FF), Err(MairError::NoDevice));
        // A register never written: all device, no normal memory.
        assert_eq!(indices(0), Err(MairError::NoNormal));
    }

    #[test]
    fn entries_carry_the_indices_found_in_mair() {
        let a = Aarch64::from_mair(0xFFBB_4400).unwrap();
        // Attribute index is bits 2-4 of a leaf entry.
        assert_eq!(a.leaf(pa(0x1000), 0, Prot::RW) >> 2 & 7, 3);
        assert_eq!(a.leaf(pa(0x1000), 0, Prot::WC) >> 2 & 7, 1);
        assert_eq!(a.leaf(pa(0x1000), 0, Prot::DEVICE) >> 2 & 7, 0);
        // x86-64 WC selects PAT1 (PWT=1, PCD=0), UC selects PAT3 (PWT=1, PCD=1).
        let x = X86_64;
        assert_eq!(x.leaf(pa(0x1000), 0, Prot::WC) & (3 << 3), 1 << 3);
        assert_eq!(x.leaf(pa(0x1000), 0, Prot::DEVICE) & (3 << 3), 3 << 3);
        assert_eq!(x.leaf(pa(0x1000), 0, Prot::RW) & (3 << 3), 0);
        // Without 0x44 in MAIR_EL1, arm64 WC falls back to device index.
        let no_nc = Aarch64::from_mair(0xFFBB_0000).unwrap();
        assert_eq!(no_nc.mair_wc, no_nc.mair_device);
    }

    #[test]
    fn arm64_entry_bits() {
        let a = ARM;
        // Page, normal memory (index 3), inner shareable, AF, UXN; RW so no AP_RO; NX so PXN.
        assert_eq!(
            a.leaf(pa(0x5000), 0, Prot::RW),
            0x5000 | 0b11 | 3 << 2 | 3 << 8 | 1 << 10 | 3 << 53
        );
        // Executable kernel text: read-only, PXN clear, UXN still set.
        assert_eq!(
            a.leaf(pa(0x5000), 0, Prot::RX),
            0x5000 | 0b11 | 3 << 2 | 1 << 7 | 3 << 8 | 1 << 10 | 1 << 54
        );
        // 2 MiB device block: index 0, not shareable, bit 1 clear.
        assert_eq!(
            a.leaf(pa(0x20_0000), 1, Prot::DEVICE),
            0x20_0000 | 1 | 1 << 10 | 3 << 53
        );
        assert!(
            a.is_leaf(a.leaf(pa(0x20_0000), 1, Prot::RW), 1) && !a.is_leaf(a.table(pa(0x7000)), 1)
        );
        assert_eq!(
            a.addr(a.leaf(pa(0x1_2345_6000), 0, Prot::RX)),
            pa(0x1_2345_6000)
        );
    }

    #[test]
    fn user_entry_bits_and_intermediate_upgrade() {
        // x86-64: USER bit set, GLOBAL bit clear, NX follows !exec.
        let x = X86_64;
        assert_eq!(
            x.leaf(pa(0x5000), 0, Prot::USER_RW),
            0x5000 | 0x007 | 1 << 63
        );
        assert_eq!(x.leaf(pa(0x5000), 0, Prot::USER_RX), 0x5000 | 0x005);
        assert_eq!(
            x.leaf(pa(0x5000), 0, Prot::USER_RO),
            0x5000 | 0x005 | 1 << 63
        );
        assert!(x.user(x.leaf(pa(0x5000), 0, Prot::USER_RW)));
        assert!(!x.user(x.leaf(pa(0x5000), 0, Prot::RW)));
        assert_eq!(x.table_for(pa(0x7000), true), 0x7007);
        assert_eq!(x.table_for(pa(0x7000), false), 0x7003);

        // Low-half non-user mapping has GLOBAL cleared; high-half keeps GLOBAL.
        let mut m = Mem::default();
        let root = m.root();
        map(&mut m, &X86_64, root, 0x1_0000, pa(0x2_0000), 0, Prot::RW).unwrap();
        let low_leaf = leaf_table(&mut m, &X86_64, root, 0x1_0000).unwrap();
        let low_e = m.read(low_leaf, index(0x1_0000, 0));
        assert_eq!(low_e & (1 << 8), 0, "low-half mapping must not be global");
        // Mapping a user page under the same intermediate tables upgrades them with USER.
        map(
            &mut m,
            &X86_64,
            root,
            0x1_1000,
            pa(0x2_1000),
            0,
            Prot::USER_RW,
        )
        .unwrap();
        assert_ne!(m.read(root, 0) & (1 << 2), 0, "PML4E upgraded to USER");

        // arm64: AP_USER, NG, PXN always set on user pages; UXN follows !exec.
        let a = ARM;
        let urw = a.leaf(pa(0x5000), 0, Prot::USER_RW);
        let urx = a.leaf(pa(0x5000), 0, Prot::USER_RX);
        assert!(a.user(urw) && a.writable(urw));
        assert!(a.user(urx) && !a.writable(urx));
        assert_ne!(urw & (1 << 11), 0, "NG set on user page");
        assert_ne!(urw & (1 << 53), 0, "PXN set on user RW");
        assert_ne!(urw & (1 << 54), 0, "UXN set on user RW");
        assert_ne!(urx & (1 << 53), 0, "PXN set on user RX");
        assert_eq!(urx & (1 << 54), 0, "UXN clear on user RX");
    }

    #[test]
    fn executable_cow_clean_and_leaf_table_edge_cases() {
        let x = X86_64;
        assert!(x.executable(x.leaf(pa(0x5000), 0, Prot::RX)));
        assert!(!x.executable(x.leaf(pa(0x5000), 0, Prot::RW)));
        assert!(x.executable(x.leaf(pa(0x5000), 0, Prot::USER_RX)));
        assert!(!x.executable(x.leaf(pa(0x5000), 0, Prot::USER_RO)));
        assert_eq!(x.cow_bit(), crate::lib::memory::pte::X64_COW_BIT);

        let a = ARM;
        assert!(a.executable(a.leaf(pa(0x5000), 0, Prot::RX)));
        assert!(!a.executable(a.leaf(pa(0x5000), 0, Prot::RW)));
        assert!(a.executable(a.leaf(pa(0x5000), 0, Prot::USER_RX)));
        assert!(!a.executable(a.leaf(pa(0x5000), 0, Prot::USER_RW)));
        assert_eq!(a.cow_bit(), crate::lib::memory::pte::ARM64_COW_BIT);
        let arm_rw = a.leaf(pa(0x5000), 0, Prot::RW);
        assert_eq!(a.clean(arm_rw), arm_rw);
        assert_eq!(a.user_table_bit(), 0);
        assert_eq!(a.global_bit(), 0);

        // leaf_table_for upgrades existing kernel tables to user on x86-64,
        // and rejects mapping through a 2 MiB block leaf.
        let mut m = Mem::default();
        let root = m.root();
        map(&mut m, &X86_64, root, 0x1_0000, pa(0x2_0000), 0, Prot::RW).unwrap();
        let l0 = leaf_table_for(&mut m, &X86_64, root, 0x1_0000, true).unwrap();
        assert_ne!(l0, Pa::ZERO);
        assert_ne!(m.read(root, 0) & (1 << 2), 0);

        // 2 MiB block rejects leaf_table_for and unmap(4 KiB).
        map(&mut m, &X86_64, root, 0x40_0000, pa(0x40_0000), 1, Prot::RW).unwrap();
        assert_eq!(
            leaf_table_for(&mut m, &X86_64, root, 0x40_1000, false),
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(unmap(&mut m, &X86_64, root, 0x40_1000), None);
        // Unmapping an address whose intermediate table doesn't exist returns None.
        assert_eq!(unmap(&mut m, &X86_64, root, 0x8000_0000), None);

        // ARM user mapping under an existing low-half kernel mapping exercises default Arch hooks.
        let mut am = Mem::default();
        let aroot = am.root();
        map(&mut am, &ARM, aroot, 0x1_0000, pa(0x2_0000), 0, Prot::RW).unwrap();
        map(
            &mut am,
            &ARM,
            aroot,
            0x1_1000,
            pa(0x2_1000),
            0,
            Prot::USER_RW,
        )
        .unwrap();
        assert_eq!(translate(&am, &ARM, aroot, 0x1_1000), Some(pa(0x2_1000)));

        // Write-watch Arch hooks on both x86-64 and arm64.
        let xrw_dirty = x.leaf(pa(0x5000), 0, Prot::USER_RW) | (1 << 6);
        assert!(x.logical_writable(xrw_dirty));
        assert!(!x.is_write_watch_armed(xrw_dirty));
        let xrw_armed = x.arm_write_watch(xrw_dirty);
        assert!(!x.dirty(xrw_armed));
        assert_eq!(x.disarm_write_watch(xrw_armed), xrw_armed);

        let arw = a.leaf(pa(0x5000), 0, Prot::USER_RW);
        let aro = a.leaf(pa(0x5000), 0, Prot::USER_RO);
        assert!(a.logical_writable(arw) && !a.is_write_watch_armed(arw));
        assert!(!a.logical_writable(aro) && a.arm_write_watch(aro) == aro);
        let a_armed = a.arm_write_watch(arw);
        assert!(
            !a.writable(a_armed),
            "armed arm64 page traps writes via AP_RO"
        );
        assert!(
            a.logical_writable(a_armed),
            "armed arm64 page stays logically writable"
        );
        assert!(a.is_write_watch_armed(a_armed));
        assert!(!a.dirty(a_armed), "clean armed arm64 page is not dirty");
        let a_disarmed = a.disarm_write_watch(a_armed);
        assert_eq!(a_disarmed, arw);
        assert!(a.writable(a_disarmed) && !a.is_write_watch_armed(a_disarmed));
    }

    #[test]
    fn split_and_set_page_cache_on_huge_pages_both_arches() {
        let arm = Aarch64 {
            mair_normal: 0,
            mair_wc: 2,
            mair_device: 1,
        };
        let hhdm = 0xFFFF_8000_0000_0000u64;
        let target_pa = pa(0x4020_3000); // inside 2nd GiB (1 GiB huge page)
        let target_va = hhdm + target_pa.raw();
        let sibling_va = target_va + PAGE_SIZE;
        let other_2m_va = hhdm + 0x4040_0000;

        for is_arm in [false, true] {
            let mut mem = Mem::default();
            let root = mem.root();
            let mut publishes = 0usize;

            if is_arm {
                map(
                    &mut mem,
                    &arm,
                    root,
                    hhdm + 0x4000_0000,
                    pa(0x4000_0000),
                    2,
                    Prot::RW,
                )
                .unwrap();
                assert_eq!(
                    lookup_cache(&mem, &arm, root, target_va),
                    Some(Cache::Cached)
                );
                let res = set_page_cache(&mut mem, &arm, root, target_va, Cache::Uncached, || {
                    publishes += 1;
                });
                assert_eq!(res, Ok(Some((Cache::Cached, true))));
                assert_eq!(publishes, 2, "1 GiB -> 2 MiB -> 4 KiB splits twice");
                assert_eq!(
                    lookup_cache(&mem, &arm, root, target_va),
                    Some(Cache::Uncached)
                );
                assert_eq!(
                    lookup_cache(&mem, &arm, root, sibling_va),
                    Some(Cache::Cached)
                );
                assert_eq!(
                    lookup_cache(&mem, &arm, root, other_2m_va),
                    Some(Cache::Cached)
                );
                assert_eq!(translate(&mem, &arm, root, target_va), Some(target_pa));
                assert_eq!(
                    translate(&mem, &arm, root, sibling_va),
                    Some(pa(target_pa.raw() + PAGE_SIZE))
                );
                assert_eq!(
                    translate(&mem, &arm, root, other_2m_va),
                    Some(pa(0x4040_0000))
                );

                // Restore WB: already split, so `did_split == false` and no publish barrier needed.
                let res = set_page_cache(&mut mem, &arm, root, target_va, Cache::Cached, || {
                    publishes += 1;
                });
                assert_eq!(res, Ok(Some((Cache::Uncached, false))));
                assert_eq!(publishes, 2);
                assert_eq!(
                    lookup_cache(&mem, &arm, root, target_va),
                    Some(Cache::Cached)
                );
                // Also verify WriteCombine round-trip.
                let res =
                    set_page_cache(&mut mem, &arm, root, target_va, Cache::WriteCombine, || {});
                assert_eq!(res, Ok(Some((Cache::Cached, false))));
                assert_eq!(
                    lookup_cache(&mem, &arm, root, target_va),
                    Some(Cache::WriteCombine)
                );
            } else {
                map(
                    &mut mem,
                    &X86_64,
                    root,
                    hhdm + 0x4000_0000,
                    pa(0x4000_0000),
                    2,
                    Prot::RW,
                )
                .unwrap();
                assert_eq!(
                    lookup_cache(&mem, &X86_64, root, target_va),
                    Some(Cache::Cached)
                );
                let res =
                    set_page_cache(&mut mem, &X86_64, root, target_va, Cache::Uncached, || {
                        publishes += 1;
                    });
                assert_eq!(res, Ok(Some((Cache::Cached, true))));
                assert_eq!(publishes, 2);
                assert_eq!(
                    lookup_cache(&mem, &X86_64, root, target_va),
                    Some(Cache::Uncached)
                );
                assert_eq!(
                    lookup_cache(&mem, &X86_64, root, sibling_va),
                    Some(Cache::Cached)
                );
                assert_eq!(
                    lookup_cache(&mem, &X86_64, root, other_2m_va),
                    Some(Cache::Cached)
                );
                assert_eq!(translate(&mem, &X86_64, root, target_va), Some(target_pa));
                assert_eq!(
                    translate(&mem, &X86_64, root, sibling_va),
                    Some(pa(target_pa.raw() + PAGE_SIZE))
                );
                assert_eq!(
                    translate(&mem, &X86_64, root, other_2m_va),
                    Some(pa(0x4040_0000))
                );

                let res = set_page_cache(
                    &mut mem,
                    &X86_64,
                    root,
                    target_va,
                    Cache::WriteCombine,
                    || {},
                );
                assert_eq!(res, Ok(Some((Cache::Uncached, false))));
                assert_eq!(
                    lookup_cache(&mem, &X86_64, root, target_va),
                    Some(Cache::WriteCombine)
                );

                let res = set_page_cache(&mut mem, &X86_64, root, target_va, Cache::Cached, || {});
                assert_eq!(res, Ok(Some((Cache::WriteCombine, false))));
                assert_eq!(
                    lookup_cache(&mem, &X86_64, root, target_va),
                    Some(Cache::Cached)
                );
            }
        }
    }

    #[test]
    fn split_oom_leaves_huge_mapping_intact() {
        let mut mem = Mem::default();
        let root = mem.root();
        let hhdm = 0xFFFF_8000_0000_0000u64;
        map(&mut mem, &X86_64, root, hhdm, Pa::ZERO, 1, Prot::RW).unwrap();
        // Exhaust table allocation before attempting 2 MiB -> 4 KiB split.
        mem.limit = Some(mem.tables.len());
        assert_eq!(
            set_page_cache(
                &mut mem,
                &X86_64,
                root,
                hhdm + 0x3000,
                Cache::Uncached,
                || {}
            ),
            Err(MapError::NoMemory)
        );
        assert_eq!(
            translate(&mem, &X86_64, root, hhdm + 0x3000),
            Some(pa(0x3000))
        );
        assert_eq!(
            lookup_cache(&mem, &X86_64, root, hhdm + 0x3000),
            Some(Cache::Cached)
        );
    }

    #[test]
    fn split_and_set_page_writable_both_arches() {
        let arm = Aarch64::from_mair(0x00_44_FF).unwrap();
        let hhdm = 0xFFFF_8000_0000_0000u64;
        let target_off = 0x0002_3000u64;
        let sibling_off = 0x0002_4000u64;

        // x86-64: 2 MiB RW+NX direct-map block -> split -> RO+NX -> restore RW+NX.
        {
            let mut mem = Mem::default();
            let root = mem.root();
            map(&mut mem, &X86_64, root, hhdm, Pa::ZERO, 1, Prot::RW).unwrap();
            let tables_before = mem.tables.len();
            let mut published = 0usize;
            // Setting writable=true on an unsplit 2 MiB RW block must not split or allocate.
            assert_eq!(
                set_page_writable(&mut mem, &X86_64, root, hhdm + target_off, true, || {
                    published += 1;
                }),
                Ok(Some((true, false)))
            );
            assert_eq!(
                prepare_page_writable(&mut mem, &X86_64, root, hhdm + target_off, true, || {
                    published += 1;
                }),
                Ok(Some(false))
            );
            assert_eq!(published, 0);
            assert_eq!(mem.tables.len(), tables_before);
            // `prepare_page_writable(..., false)` splits without altering permissions.
            assert_eq!(
                prepare_page_writable(&mut mem, &X86_64, root, hhdm + target_off, false, || {
                    published += 1;
                }),
                Ok(Some(true))
            );
            assert_eq!(published, 1);
            assert_eq!(
                lookup_prot(&mem, &X86_64, root, hhdm + target_off),
                Some((pa(target_off), Prot::RW))
            );
            let res = set_page_writable(&mut mem, &X86_64, root, hhdm + target_off, false, || {
                published += 1;
            });
            assert_eq!(res, Ok(Some((true, false))));
            assert_eq!(published, 1);
            assert_eq!(
                lookup_prot(&mem, &X86_64, root, hhdm + target_off),
                Some((pa(target_off), Prot::RO))
            );
            assert_eq!(
                lookup_prot(&mem, &X86_64, root, hhdm + sibling_off),
                Some((pa(sibling_off), Prot::RW))
            );
            // Idempotent RO write does not split again.
            assert_eq!(
                set_page_writable(&mut mem, &X86_64, root, hhdm + target_off, false, || {
                    published += 1;
                }),
                Ok(Some((false, false)))
            );
            assert_eq!(published, 1);
            // Restore RW+NX.
            assert_eq!(
                set_page_writable(&mut mem, &X86_64, root, hhdm + target_off, true, || {}),
                Ok(Some((false, false)))
            );
            assert_eq!(
                lookup_prot(&mem, &X86_64, root, hhdm + target_off),
                Some((pa(target_off), Prot::RW))
            );
            // Unaligned & unmapped edge cases.
            assert_eq!(
                set_page_writable(&mut mem, &X86_64, root, hhdm + 1, false, || {}),
                Err(MapError::Unaligned)
            );
            assert_eq!(
                set_page_writable(&mut mem, &X86_64, root, hhdm + 0x4000_0000, false, || {}),
                Ok(None)
            );
        }

        // aarch64: 2 MiB RW+NX direct-map block -> split -> RO+NX -> restore RW+NX,
        // plus WC cache-attribute preservation.
        {
            let mut mem = Mem::default();
            let root = mem.root();
            map(&mut mem, &arm, root, hhdm, Pa::ZERO, 1, Prot::RW).unwrap();
            let tables_before = mem.tables.len();
            assert_eq!(
                set_page_writable(&mut mem, &arm, root, hhdm + target_off, true, || {}),
                Ok(Some((true, false)))
            );
            assert_eq!(mem.tables.len(), tables_before);
            let res = set_page_writable(&mut mem, &arm, root, hhdm + target_off, false, || {});
            assert_eq!(res, Ok(Some((true, true))));
            assert_eq!(
                lookup_prot(&mem, &arm, root, hhdm + target_off),
                Some((pa(target_off), Prot::RO))
            );
            assert_eq!(
                lookup_prot(&mem, &arm, root, hhdm + sibling_off),
                Some((pa(sibling_off), Prot::RW))
            );
            // Preserve WC cache attribute across RO/RW toggle.
            let wc_va = hhdm + 0x0020_0000;
            map(&mut mem, &arm, root, wc_va, pa(0x0020_0000), 1, Prot::WC).unwrap();
            assert_eq!(
                set_page_writable(&mut mem, &arm, root, wc_va + 0x1000, false, || {}),
                Ok(Some((true, true)))
            );
            assert_eq!(
                lookup_prot(&mem, &arm, root, wc_va + 0x1000),
                Some((
                    pa(0x0020_1000),
                    Prot {
                        write: false,
                        exec: false,
                        user: false,
                        cache: Cache::WriteCombine,
                    }
                ))
            );
        }
    }

    #[test]
    fn cache_overrides_refcounts_conflicts_and_cleanup() {
        let mut table = CacheOverrides::new();
        let mut activated = Vec::new();
        table
            .acquire(Pfn::new(10), PageCount::new(3), Cache::Uncached, |pfn| {
                activated.push(pfn)
            })
            .unwrap();
        assert_eq!(activated, [Pfn::new(10), Pfn::new(11), Pfn::new(12)]);
        assert_eq!(table.get(Pfn::new(11)), Some(Cache::Uncached));

        // Overlapping same-type acquire only activates newly covered frames.
        activated.clear();
        table
            .acquire(Pfn::new(11), PageCount::new(3), Cache::Uncached, |pfn| {
                activated.push(pfn)
            })
            .unwrap();
        assert_eq!(activated, [Pfn::new(13)]);

        // Conflicting type on any frame in the span fails atomically.
        activated.clear();
        assert_eq!(
            table.acquire(
                Pfn::new(12),
                PageCount::new(3),
                Cache::WriteCombine,
                |pfn| activated.push(pfn)
            ),
            Err(CacheOverrideError::Conflict)
        );
        assert!(activated.is_empty());
        assert_eq!(table.get(Pfn::new(14)), None);

        // Releasing first mapping restores only frame 10; 11..=13 remain active.
        let mut restored = Vec::new();
        table.release(Pfn::new(10), PageCount::new(3), |pfn| restored.push(pfn));
        assert_eq!(restored, [Pfn::new(10)]);
        assert_eq!(table.get(Pfn::new(10)), None);
        assert_eq!(table.get(Pfn::new(11)), Some(Cache::Uncached));
        assert!(table.take_empty().is_none());

        // Releasing second mapping restores 11..=13 and empties storage.
        restored.clear();
        table.release(Pfn::new(11), PageCount::new(3), |pfn| restored.push(pfn));
        assert_eq!(restored, [Pfn::new(11), Pfn::new(12), Pfn::new(13)]);
        assert!(table.is_empty());
        assert!(table.take_empty().is_some());
        assert!(table.take_empty().is_none());
    }
}
