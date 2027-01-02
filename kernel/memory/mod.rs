//! Memory manager: physical frames and their database, kernel mappings,
//! the pool.
//!
//! The arithmetic lives in `lib/mm`, where the host tests it. This module
//! binds it to real memory.
//!
//! Only `EfiConventionalMemory` is handed to the frame allocator. Memory
//! the loader allocated and firmware's boot-services memory stay
//! reserved.

pub(crate) mod cache;
pub(crate) mod contig;
pub(crate) mod exports;
pub(crate) mod fault;
pub(crate) mod flush;
pub(crate) mod io;
pub(crate) mod map;
pub(crate) mod pagefile;
pub(crate) mod pfn;
pub(crate) mod pool;
pub(crate) mod section;
pub(crate) mod session;
pub(crate) mod space;
pub(crate) mod stack;
pub(crate) mod syscalls;
pub(crate) mod trim;
pub(crate) mod user;
pub(crate) mod view;
mod view_ops;
pub(crate) mod vm;
mod vm_ops;
pub(crate) mod writer;

use crate::lib::bootinfo::{BootInfo, EFI_CONVENTIONAL, FirmwareUse, MemRegion};
use crate::lib::kcore::BootOnce;
use crate::lib::memory::frames::{Layout, LayoutError, Within};
pub(crate) use crate::lib::memory::{Pa, PageCount, Pfn, ProtoPte};
use core::sync::atomic::{AtomicU64, Ordering};

pub(crate) const PAGE_SIZE: usize = 4096;
pub(crate) use user::{LOWEST_USER_ADDRESS, USER_PROBE_ADDRESS};

/// Return `true` if `[addr, addr + len)` lies entirely within the valid user
/// virtual address range (below [`USER_PROBE_ADDRESS`] and disjoint from
/// firmware runtime regions).
#[inline]
pub(crate) fn is_user_range(addr: usize, len: usize) -> bool {
    user::UserRange::new(addr, len).is_some()
}

/// Direct-map base offset and firmware memory map descriptor published once at
/// `mm::init`.
#[derive(Clone, Copy)]
struct BootMap {
    hhdm: u64,
    mmap_phys: Pa,
    mmap_len: u64,
    mmap_desc_size: u64,
}

static BOOT_MAP: BootOnce<BootMap> = BootOnce::new();

/// Physical RAM upper bound and usable conventional RAM frame count computed
/// once at `mm::init`.
#[derive(Clone, Copy)]
struct RamLimits {
    ram_top: u64,
    total_usable_frames: u64,
}

static RAM_LIMITS: BootOnce<RamLimits> = BootOnce::new();
/// System-wide virtual commit charge in 4 KiB pages (private user allocations
/// and committed pagefile sections).
// ATOMIC(protocol(Lock-Free Publication and Claims)): system-wide commit charge updated atomically via CAS against limit
static GLOBAL_COMMITTED_PAGES: AtomicU64 = AtomicU64::new(0);

/// Usable physical RAM frames recorded at boot.
pub(crate) fn total_usable_frames() -> u64 {
    RAM_LIMITS.try_get().map_or(0, |r| r.total_usable_frames)
}

/// System-wide commit limit in 4 KiB pages (`usable RAM + active pagefiles`).
pub(crate) fn commit_limit() -> u64 {
    total_usable_frames().saturating_add(pagefile::total_pages())
}

/// Current system-wide committed page count in 4 KiB pages.
pub(crate) fn committed_pages() -> u64 {
    GLOBAL_COMMITTED_PAGES.load(Ordering::Acquire)
}

/// Atomically charge `pages` against the global commit limit; returns `false`
/// (leaving the charge unchanged) if the request would exceed [`commit_limit`].
pub(crate) fn try_charge_commit(pages: u64) -> bool {
    if pages == 0 {
        return true;
    }
    let limit = commit_limit();
    let mut cur = GLOBAL_COMMITTED_PAGES.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(pages) else {
            return false;
        };
        if next > limit {
            return false;
        }
        match GLOBAL_COMMITTED_PAGES.compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

/// Attempt to extend active paging files to cover a commit charge of `pages`.
/// Must be called at `PASSIVE_LEVEL` with APCs enabled and no NK passive locks
/// held. Returns `false` immediately without touching disk if the deficit
/// exceeds the configured `max_pages` headroom across all paging files.
pub(crate) fn grow_commit_for(pages: u64) -> bool {
    if pages == 0 {
        return true;
    }
    let Some(needed_total) = committed_pages().checked_add(pages) else {
        return false;
    };
    let deficit = needed_total.saturating_sub(commit_limit());
    if deficit == 0 {
        return true;
    }
    if deficit > pagefile::max_growable_pages() {
        return false;
    }
    pagefile::grow_for_commit(deficit)
}

/// Charge `pages` against the global commit limit, extending paging files at
/// `PASSIVE_LEVEL` (with no passive locks held) and retrying up to 8 times if
/// the current commit limit is exceeded.
pub(crate) fn try_charge_commit_or_grow(pages: u64) -> bool {
    const MAX_COMMIT_GROW_RETRIES: usize = 8;
    if try_charge_commit(pages) {
        return true;
    }
    for _ in 0..MAX_COMMIT_GROW_RETRIES {
        if !grow_commit_for(pages) {
            return false;
        }
        if try_charge_commit(pages) {
            return true;
        }
    }
    false
}

/// Release `pages` previously charged via [`try_charge_commit`].
pub(crate) fn uncharge_commit(pages: u64) {
    if pages == 0 {
        return;
    }
    let mut cur = GLOBAL_COMMITTED_PAGES.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(pages);
        match GLOBAL_COMMITTED_PAGES.compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

/// The direct-map address of physical address `pa`.
pub(crate) fn phys_to_virt(pa: Pa) -> *mut u8 {
    (BOOT_MAP.get().hhdm + pa.raw()) as *mut u8
}

/// The direct-map address of physical address `pa`, or `None` before [`init`].
pub(crate) fn try_phys_to_virt(pa: Pa) -> Option<*mut u8> {
    BOOT_MAP.try_get().map(|m| (m.hhdm + pa.raw()) as *mut u8)
}

/// The physical address behind a direct-map virtual address.
pub(crate) fn direct_to_phys(addr: usize) -> Pa {
    Pa::new(addr as u64 - BOOT_MAP.get().hhdm)
}

/// Lock-free range check: whether `[addr, addr + len)` lies entirely within
/// the direct-mapped physical RAM window `[HHDM, HHDM + RAM_TOP)` (excluding
/// kernel stacks, driver images, user space, and guard pages).
#[inline]
pub(crate) fn is_direct_ram(addr: usize, len: usize) -> bool {
    let Some(map) = BOOT_MAP.try_get() else {
        return false;
    };
    let Some(ram) = RAM_LIMITS.try_get() else {
        return false;
    };
    if map.hhdm == 0 || ram.ram_top == 0 {
        return false;
    }
    let a = addr as u64;
    let Some(end) = a.checked_add(len as u64) else {
        return false;
    };
    let Some(limit) = map.hhdm.checked_add(ram.ram_top) else {
        return false;
    };
    a >= map.hhdm && end <= limit
}

/// The regions of firmware's memory map, once `init` has run.
fn memory_map() -> impl Iterator<Item = MemRegion> {
    let bm = *BOOT_MAP.get();
    // SAFETY: the loader left `len` bytes of memory map at `phys` in
    // loader-reserved memory, reachable through the direct map and never
    // written again.
    let map: crate::foreign::ForeignSlice<'static, u8> = unsafe {
        crate::foreign::ForeignSlice::from_raw(
            phys_to_virt(bm.mmap_phys),
            crate::rt::usize_from_u64(bm.mmap_len),
        )
    }
    .unwrap_or_else(crate::foreign::ForeignSlice::empty);
    crate::lib::bootinfo::regions(map, crate::rt::usize_from_u64(bm.mmap_desc_size))
}

/// Maximum merged firmware runtime intervals cached for O(1)/O(log N)
/// `overlaps_firmware` queries (falls back to a raw memory-map scan on
/// overflow).
const MAX_CACHED_FIRMWARE_RANGES: usize = 64;

/// Sorted, merged firmware runtime physical intervals (`[start, end)`) built
/// once in `mm::init` so `ProbeForRead`/`ProbeForWrite`/`UserRange::new` in
/// the System process avoid scanning the raw UEFI memory map on every call.
struct FirmwareIndex {
    ranges: [(u64, u64); MAX_CACHED_FIRMWARE_RANGES],
    len: usize,
    min_start: u64,
    max_end: u64,
    overflow: bool,
}

static FIRMWARE_INDEX: BootOnce<FirmwareIndex> = BootOnce::new();

/// Maximum merged pure-RAM intervals cached for O(log N) `is_ram` queries
/// (falls back to a raw memory-map scan on overflow).
const MAX_CACHED_RAM_RANGES: usize = 64;

/// Sorted, merged physical RAM intervals with all overlapping non-RAM
/// descriptors subtracted, built once in `mm::init`.
struct RamIndex {
    ranges: [(u64, u64); MAX_CACHED_RAM_RANGES],
    len: usize,
    overflow: bool,
}

static RAM_INDEX: BootOnce<RamIndex> = BootOnce::new();

impl RamIndex {
    fn build() -> Self {
        let mut ranges = [(0u64, 0u64); MAX_CACHED_RAM_RANGES];
        let mut len = 0usize;
        let mut overflow = false;
        for r in memory_map() {
            if !r.is_ram() || r.pages == 0 {
                continue;
            }
            let start = r.phys;
            let end = r.end();
            if end <= start {
                continue;
            }
            // Subtract every overlapping non-RAM descriptor cleanly.
            let mut cursor = start;
            while cursor < end {
                loop {
                    let mut advanced = false;
                    for ex in memory_map() {
                        if ex.is_ram() || ex.pages == 0 {
                            continue;
                        }
                        let ex_end = ex.end();
                        if ex.phys <= cursor && cursor < ex_end {
                            cursor = ex_end;
                            advanced = true;
                            if cursor >= end {
                                break;
                            }
                        }
                    }
                    if !advanced || cursor >= end {
                        break;
                    }
                }
                if cursor >= end {
                    break;
                }
                let mut next_cut = end;
                for ex in memory_map() {
                    if ex.is_ram() || ex.pages == 0 {
                        continue;
                    }
                    if ex.phys > cursor && ex.phys < next_cut {
                        next_cut = ex.phys;
                    }
                }
                if len == MAX_CACHED_RAM_RANGES {
                    overflow = true;
                    break;
                }
                ranges[len] = (cursor, next_cut);
                len += 1;
                cursor = next_cut;
            }
            if overflow {
                break;
            }
        }
        if overflow || len == 0 {
            return Self {
                ranges,
                len: 0,
                overflow,
            };
        }
        for i in 1..len {
            let key = ranges[i];
            let mut j = i;
            while j > 0 && ranges[j - 1].0 > key.0 {
                ranges[j] = ranges[j - 1];
                j -= 1;
            }
            ranges[j] = key;
        }
        let mut out = 1usize;
        for i in 1..len {
            let (s, e) = ranges[i];
            if s <= ranges[out - 1].1 {
                ranges[out - 1].1 = ranges[out - 1].1.max(e);
            } else {
                ranges[out] = (s, e);
                out += 1;
            }
        }
        Self {
            ranges,
            len: out,
            overflow: false,
        }
    }

    #[inline]
    fn contains(&self, start: u64, end: u64) -> bool {
        let slice = &self.ranges[..self.len];
        let pos = slice.partition_point(|&(_, r_end)| r_end <= start);
        pos < slice.len() && slice[pos].0 <= start && end <= slice[pos].1
    }
}

impl FirmwareIndex {
    fn build() -> Self {
        let mut ranges = [(0u64, 0u64); MAX_CACHED_FIRMWARE_RANGES];
        let mut len = 0usize;
        let mut overflow = false;
        for (r, _) in firmware_regions() {
            if r.pages == 0 {
                continue;
            }
            let start = r.phys;
            let end = r.end();
            if end <= start {
                continue;
            }
            if len == MAX_CACHED_FIRMWARE_RANGES {
                overflow = true;
                break;
            }
            ranges[len] = (start, end);
            len += 1;
        }
        if overflow || len == 0 {
            return Self {
                ranges,
                len: 0,
                min_start: u64::MAX,
                max_end: 0,
                overflow,
            };
        }
        // Insertion sort small array (typically 3-12 firmware runtime regions).
        for i in 1..len {
            let key = ranges[i];
            let mut j = i;
            while j > 0 && ranges[j - 1].0 > key.0 {
                ranges[j] = ranges[j - 1];
                j -= 1;
            }
            ranges[j] = key;
        }
        // Merge overlapping or adjacent intervals in place.
        let mut out = 1usize;
        for i in 1..len {
            let (s, e) = ranges[i];
            if s <= ranges[out - 1].1 {
                ranges[out - 1].1 = ranges[out - 1].1.max(e);
            } else {
                ranges[out] = (s, e);
                out += 1;
            }
        }
        Self {
            ranges,
            len: out,
            min_start: ranges[0].0,
            max_end: ranges[out - 1].1,
            overflow: false,
        }
    }

    #[inline]
    fn overlaps(&self, address: u64, len: u64) -> bool {
        if len == 0 || self.len == 0 {
            return false;
        }
        let end = address.saturating_add(len);
        if end <= self.min_start || address >= self.max_end {
            return false;
        }
        let slice = &self.ranges[..self.len];
        let pos = slice.partition_point(|&(_, r_end)| r_end <= address);
        pos < slice.len() && slice[pos].0 < end
    }
}

/// Whether `[address, address + len)` overlaps any firmware runtime region.
#[inline]
pub(crate) fn overlaps_firmware(address: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    if let Some(idx) = FIRMWARE_INDEX.try_get()
        && !idx.overflow
    {
        return idx.overlaps(address, len);
    }
    firmware_regions().any(|(region, _)| region.overlaps(address, len))
}

/// The memory firmware's runtime services use, code and data: what the
/// low half of the address space holds, each region at its physical
/// address.
pub(crate) fn firmware_regions() -> impl Iterator<Item = (MemRegion, FirmwareUse)> {
    memory_map().filter_map(|r| match r.firmware_use() {
        Some(FirmwareUse::LoaderCode) | None => None,
        Some(use_) => Some((r, use_)),
    })
}

/// Set up the frame allocator and the page-frame-number database from
/// the firmware memory map.
pub(crate) fn init(info: &BootInfo) -> Result<(), &'static str> {
    BOOT_MAP.init(BootMap {
        hhdm: info.hhdm_base,
        mmap_phys: Pa::new(info.mmap_phys),
        mmap_len: info.mmap_len,
        mmap_desc_size: info.mmap_desc_size,
    });
    let ram_top = memory_map()
        .filter(|r| r.is_ram() || r.is_firmware_mem())
        .map(|r| r.end())
        .max()
        .unwrap_or(0);
    let usable = || {
        memory_map()
            .filter(|r| r.kind == EFI_CONVENTIONAL)
            .map(|r| (Pa::new(r.phys), PageCount::new(r.pages)))
    };
    let non_usable = || {
        memory_map()
            .filter(|r| r.kind != EFI_CONVENTIONAL)
            .map(|r| (Pa::new(r.phys), PageCount::new(r.pages)))
    };
    let layout = Layout::of_excluding(usable(), non_usable).map_err(|e| match e {
        LayoutError::NoMemory => "no usable memory",
        LayoutError::NoRoom => "no region large enough for the frame bitmap",
    })?;
    #[expect(
        clippy::disallowed_methods,
        reason = "NK-owned physical frame bitmap allocated during mm::init"
    )]
    // SAFETY: `home` is free RAM per the memory map, large enough for
    // `words` u64s, page aligned, and reserved by `build` so nothing
    // else is ever handed this storage.
    let bits = unsafe {
        core::slice::from_raw_parts_mut(phys_to_virt(layout.home).cast::<u64>(), layout.words)
    };
    let bitmap = layout.build_excluding(bits, usable(), non_usable);
    RAM_LIMITS.init(RamLimits {
        ram_top,
        total_usable_frames: bitmap.free_frames().raw(),
    });
    FIRMWARE_INDEX.init(FirmwareIndex::build());
    RAM_INDEX.init(RamIndex::build());
    pfn::init(bitmap, layout.nframes)
}

fn alloc_frames_unzeroed_opt(count: usize, within: Option<&Within>) -> Option<Pa> {
    if count == 1 && within.is_none() {
        return pfn::take_single_cached().map(Pfn::pa);
    }
    let first = pfn::take(&mut pfn::lock(), PageCount::from_usize(count), within);
    let pfn = match first {
        Some(pfn) => pfn,
        None => {
            pfn::drain_frame_caches();
            pfn::take(&mut pfn::lock(), PageCount::from_usize(count), within)?
        }
    };
    Some(pfn.pa())
}

fn alloc_frames_opt(count: usize, within: Option<&Within>) -> Option<Pa> {
    let pa = alloc_frames_unzeroed_opt(count, within)?;
    // SAFETY: the allocator just gave us exclusive ownership of these
    // frames, and the direct map covers all RAM.
    unsafe { core::ptr::write_bytes(phys_to_virt(pa), 0, count * PAGE_SIZE) };
    Some(pa)
}

/// Allocate `count` contiguous, unzeroed frames. Contents are unspecified.
pub(in crate::memory) fn alloc_frames_unzeroed(count: usize) -> Option<Pa> {
    alloc_frames_unzeroed_opt(count, None)
}

/// Allocate `count` contiguous, zeroed frames. Returns the physical address.
pub(in crate::memory) fn alloc_frames(count: usize) -> Option<Pa> {
    alloc_frames_opt(count, None)
}

/// Allocate `count` contiguous, zeroed frames where `within` allows.
/// Returns the physical address.
pub(in crate::memory) fn alloc_frames_within(count: usize, within: &Within) -> Option<Pa> {
    alloc_frames_opt(count, Some(within))
}

/// Whether the `bytes` bytes of physical memory at `pa` are all RAM, of
/// any kind: memory firmware's map describes that is not device
/// registers.
pub(crate) fn is_ram(pa: Pa, bytes: u64) -> bool {
    if crate::executive::bootgfx::overlaps_framebuffer(pa.raw(), bytes) {
        return false;
    }
    let Some(end) = pa.raw().checked_add(bytes) else {
        return false;
    };
    if bytes == 0 {
        return true;
    }
    if let Some(idx) = RAM_INDEX.try_get()
        && !idx.overflow
    {
        return idx.contains(pa.raw(), end);
    }
    if memory_map().any(|r| !r.is_ram() && r.overlaps(pa.raw(), bytes)) {
        return false;
    }
    let mut at = pa.raw();
    // The range may run across regions that touch.
    while at < end {
        match memory_map().find(|r| r.is_ram() && r.contains(at, 1)) {
            Some(region) => at = region.end(),
            None => return false,
        }
    }
    true
}

/// How much physical memory, from address zero, the direct map holds
/// for certain: up to where RAM ends.
pub(crate) fn direct_map_bytes() -> u64 {
    RAM_LIMITS.try_get().map_or(0, |r| r.ram_top)
}

/// Return frames from `alloc_frames`. A double free is a kernel bug.
///
/// # Safety
/// `[pa, pa + count * PAGE_SIZE)` must be a live allocation from
/// [`alloc_frames`] or [`alloc_frames_within`] with no remaining references,
/// page-table mappings, or DMA accesses.
pub(in crate::memory) unsafe fn free_frames(pa: Pa, count: usize) {
    if count == 1 {
        pfn::free_single_cached(pa.pfn());
        return;
    }
    pfn::give_back(&mut pfn::lock(), pa.pfn(), PageCount::from_usize(count));
}

/// Free a private, COW, or relocated-image user frame, releasing any retained
/// clean paging-file swap slot tracked in `PfnDb` outside `pfn::lock()`.
///
/// # Safety
/// `pa` must be an unmapped, no-longer-referenced single 4 KiB user frame.
pub(in crate::memory) unsafe fn free_private_user_frame(pa: Pa) {
    let slot = pfn::clear_private_user(pa.pfn());
    // SAFETY: caller guarantees `pa` is an unmapped private user frame.
    unsafe { free_frames(pa, 1) };
    if let Some((pf_idx, pg_off)) = slot {
        pagefile::free_slot(pf_idx, pg_off);
    }
}

/// Uniquely owned single zeroed physical frame allocated from [`alloc_frames`].
///
/// Automatically returns the frame to the PFN database on [`Drop`] unless
/// transferred via [`Self::into_pa`] when installed into a page table,
/// prototype PTE, or driver structure.
///
/// # Invariants
/// - `self.pa` is page-aligned and names a single live physical frame allocated
///   by [`alloc_frames`] or [`alloc_frames_within`].
/// - `self` uniquely owns the frame; when `self` drops, no references,
///   page-table mappings, or active DMA accesses remain to `self.pa`.
#[must_use = "dropping an OwnedFrame immediately frees the physical frame"]
pub(crate) struct OwnedFrame {
    pa: Pa,
}

impl OwnedFrame {
    /// Allocate one zeroed physical frame.
    pub(crate) fn alloc() -> Option<Self> {
        alloc_frames(1).map(|pa| Self { pa })
    }

    /// Allocate one unzeroed physical frame (for callers that immediately
    /// overwrite all 4096 bytes, such as COW page copies).
    pub(crate) fn alloc_unzeroed() -> Option<Self> {
        alloc_frames_unzeroed(1).map(|pa| Self { pa })
    }

    /// Allocate one zeroed physical frame within `within`.
    pub(crate) fn alloc_within(within: &Within) -> Option<Self> {
        alloc_frames_within(1, within).map(|pa| Self { pa })
    }

    /// Page-aligned physical address of the owned frame.
    #[inline]
    pub(crate) const fn pa(&self) -> Pa {
        self.pa
    }

    /// Page frame number (`pa / PAGE_SIZE`).
    #[inline]
    pub(crate) const fn pfn(&self) -> Pfn {
        self.pa.pfn()
    }

    /// Read the 64-bit word at `index` (`0..512`) inside this owned frame via
    /// volatile access (suitable for hardware page tables and descriptor rings).
    #[inline]
    pub(crate) fn read_u64(&self, index: usize) -> u64 {
        assert!(index < PAGE_SIZE / 8, "OwnedFrame::read_u64 out of bounds");
        read_direct_u64(self.pa, index)
    }

    /// Write the 64-bit word at `index` (`0..512`) inside this owned frame via
    /// volatile access (suitable for hardware page tables and descriptor rings).
    #[inline]
    pub(crate) fn write_u64(&mut self, index: usize, value: u64) {
        assert!(index < PAGE_SIZE / 8, "OwnedFrame::write_u64 out of bounds");
        write_direct_u64(self.pa, index, value);
    }

    /// Disarm the guard and transfer ownership of the physical address.
    #[inline]
    pub(crate) fn into_pa(self) -> Pa {
        let this = core::mem::ManuallyDrop::new(self);
        this.pa
    }
}

impl Drop for OwnedFrame {
    fn drop(&mut self) {
        // SAFETY: `self` uniquely owns this single live frame from `alloc_frames(1)`.
        unsafe { free_frames(self.pa, 1) };
    }
}

/// Uniquely owned contiguous run of zeroed physical frames allocated from
/// [`alloc_frames`] or [`alloc_frames_within`].
///
/// Automatically returns the run to the PFN database on [`Drop`] unless
/// transferred via [`Self::into_pa`].
///
/// # Invariants
/// - `self.pa` is page-aligned and `[self.pa, self.pa + self.count * PAGE_SIZE)`
///   is a contiguous run of `self.count` live physical frames allocated by
///   [`alloc_frames`] or [`alloc_frames_within`].
/// - `self` uniquely owns the run; when `self` drops, no references,
///   page-table mappings, or active DMA accesses remain to any frame in the run.
#[must_use = "dropping an OwnedFrames immediately frees the physical frames"]
pub(crate) struct OwnedFrames {
    pa: Pa,
    count: usize,
}

impl OwnedFrames {
    /// Allocate `count` contiguous zeroed physical frames.
    pub(crate) fn alloc(count: usize) -> Option<Self> {
        alloc_frames(count).map(|pa| Self { pa, count })
    }

    /// Allocate `count` contiguous zeroed physical frames within `within`.
    pub(crate) fn alloc_within(count: usize, within: &Within) -> Option<Self> {
        alloc_frames_within(count, within).map(|pa| Self { pa, count })
    }

    /// Adopt ownership of a contiguous run of `count` live physical frames
    /// previously transferred out via [`Self::into_pa`].
    ///
    /// # Safety
    /// `[pa, pa + count * PAGE_SIZE)` must be a live contiguous allocation from
    /// the PFN allocator that is now uniquely owned by the caller, with no
    /// remaining references, page-table mappings, or DMA accesses when the
    /// returned `OwnedFrames` drops.
    #[inline]
    pub(crate) unsafe fn adopt(pa: Pa, count: usize) -> Self {
        Self { pa, count }
    }

    /// Page-aligned physical address of the first frame in the run.
    #[inline]
    pub(crate) const fn pa(&self) -> Pa {
        self.pa
    }

    /// Read the 64-bit word at `index` (`0..self.count * 512`) inside this
    /// owned frame run via volatile access.
    #[inline]
    #[allow(dead_code)] // Used by arm64 SMMUv3 stream table / queues.
    pub(crate) fn read_u64(&self, index: usize) -> u64 {
        assert!(
            index < self.count * (PAGE_SIZE / 8),
            "OwnedFrames::read_u64 out of bounds"
        );
        read_direct_u64(self.pa, index)
    }

    /// Write the 64-bit word at `index` (`0..self.count * 512`) inside this
    /// owned frame run via volatile access.
    #[inline]
    #[allow(dead_code)] // Used by arm64 SMMUv3 stream table / queues.
    pub(crate) fn write_u64(&mut self, index: usize, value: u64) {
        assert!(
            index < self.count * (PAGE_SIZE / 8),
            "OwnedFrames::write_u64 out of bounds"
        );
        write_direct_u64(self.pa, index, value);
    }

    /// Disarm the guard and transfer ownership of the run's physical address.
    #[inline]
    pub(crate) fn into_pa(self) -> Pa {
        let this = core::mem::ManuallyDrop::new(self);
        this.pa
    }
}

impl Drop for OwnedFrames {
    fn drop(&mut self) {
        // SAFETY: `self` uniquely owns this live frame run from `alloc_frames`.
        unsafe { free_frames(self.pa, self.count) };
    }
}

#[inline]
fn read_direct_u64(base: Pa, index: usize) -> u64 {
    let slot = phys_to_virt(base).cast::<u64>().wrapping_add(index);
    // SAFETY: caller bounds-checked `index` against its exclusively owned direct-mapped frame run.
    unsafe { io::read_frame_u64(slot) }
}

#[inline]
fn write_direct_u64(base: Pa, index: usize, value: u64) {
    let slot = phys_to_virt(base).cast::<u64>().wrapping_add(index);
    // SAFETY: caller bounds-checked `index` against its exclusively owned direct-mapped frame run.
    unsafe { io::write_frame_u64(slot, value) };
}

/// RAII TLB shootdown accumulator over a contiguous bounding range `[lo, hi)`.
///
/// Tracks modified page virtual addresses via [`Self::note_page`] and flushes
/// the bounding range across processors automatically on [`Drop`] (when
/// enabled), so early-return paths cannot forget a required shootdown. Call
/// [`Self::flush`] explicitly mid-loop before freeing unmapped physical frames
/// in fixed-size batches.
pub(crate) struct TlbBatch {
    lo: u64,
    hi: u64,
    root: Option<Pa>,
    enabled: bool,
}

impl TlbBatch {
    /// Create an enabled global (all-CPU) TLB shootdown batch for kernel VAs.
    #[inline]
    pub(crate) const fn new() -> Self {
        Self::conditional(true)
    }

    /// Create an enabled per-address-space TLB shootdown batch targeting only
    /// processors currently running `root`.
    #[inline]
    pub(crate) const fn for_space(root: Pa) -> Self {
        Self::for_space_conditional(root, true)
    }

    /// Create a per-address-space TLB shootdown batch that only flushes when
    /// `enabled` is true.
    #[inline]
    pub(crate) const fn for_space_conditional(root: Pa, enabled: bool) -> Self {
        Self {
            lo: u64::MAX,
            hi: 0,
            root: Some(root),
            enabled,
        }
    }

    /// Create a TLB shootdown batch that only flushes when `enabled` is true.
    #[inline]
    pub(crate) const fn conditional(enabled: bool) -> Self {
        Self {
            lo: u64::MAX,
            hi: 0,
            root: None,
            enabled,
        }
    }

    /// Expand the pending shootdown bounding range to include the 4 KiB page at `va`.
    #[inline]
    pub(crate) fn note_page(&mut self, va: u64) {
        self.lo = self.lo.min(va);
        self.hi = self.hi.max(va + PAGE_SIZE as u64);
    }

    /// Issue a cross-processor TLB shootdown for all noted pages (if enabled)
    /// and reset the accumulator to empty.
    #[inline]
    pub(crate) fn flush(&mut self) {
        if self.enabled && self.hi > self.lo {
            let pages = crate::rt::usize_from_u64((self.hi - self.lo) / PAGE_SIZE as u64);
            match self.root {
                Some(root) => crate::arch::flush_tlb_range_in(root, self.lo, pages),
                None => crate::arch::flush_tlb_range(self.lo, pages),
            }
        }
        self.lo = u64::MAX;
        self.hi = 0;
    }
}

impl Drop for TlbBatch {
    #[inline]
    fn drop(&mut self) {
        self.flush();
    }
}

/// The memory NK uses as RAM, in frames: how many there are, and the
/// numbers of the lowest and the highest.
pub(crate) fn physical_memory() -> (u64, u64, u64) {
    let frame = PAGE_SIZE as u64;
    memory_map()
        .filter(|r| r.kind == EFI_CONVENTIONAL && r.pages != 0)
        .fold((0, u64::MAX, 0), |(pages, lowest, highest), r| {
            let first = r.phys / frame;
            (
                pages + r.pages,
                lowest.min(first),
                highest.max(first + r.pages - 1),
            )
        })
}

pub(crate) fn free_frame_count() -> u64 {
    let mut g = pfn::lock();
    let Some(f) = g.as_ref() else {
        return 0;
    };
    let bm = f.bitmap.free_frames().raw();
    let res = pfn::reserve_frame_count(&mut g);
    bm + res + pfn::cached_frame_count()
}

/// Windows `PHYSICAL_MEMORY_RANGE` returned by [`MmGetPhysicalMemoryRanges`].
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct PhysicalMemoryRange {
    pub base_address: i64,
    pub number_of_bytes: i64,
}

const TAG_PHYS_RANGES: u32 = u32::from_le_bytes(*b"MmPr");

fn physical_memory_ranges() -> *mut PhysicalMemoryRange {
    let mut ranges: alloc::vec::Vec<PhysicalMemoryRange> = alloc::vec::Vec::new();
    for r in memory_map().filter(|r| r.is_ram() && r.pages > 0) {
        let base = r.phys as i64;
        let len = (r.pages * PAGE_SIZE as u64) as i64;
        if let Some(last) = ranges.last_mut()
            && last.base_address.saturating_add(last.number_of_bytes) == base
        {
            last.number_of_bytes = last.number_of_bytes.saturating_add(len);
        } else {
            ranges.push(PhysicalMemoryRange {
                base_address: base,
                number_of_bytes: len,
            });
        }
    }
    ranges.push(PhysicalMemoryRange {
        base_address: 0,
        number_of_bytes: 0,
    });
    let bytes = ranges.len() * size_of::<PhysicalMemoryRange>();
    let Ok(mut block) = pool::PoolBlock::try_alloc(bytes, TAG_PHYS_RANGES) else {
        return core::ptr::null_mut();
    };
    let buf = block.as_mut_ptr().cast::<PhysicalMemoryRange>();
    // SAFETY: `buf` is freshly allocated for `ranges.len()` entries.
    unsafe { buf.copy_from_nonoverlapping(ranges.as_ptr(), ranges.len()) };
    block.into_raw().cast::<PhysicalMemoryRange>()
}

/// Load a kernel or session image by UTF-16 path and optional registration base
/// name (`MmLoadSystemImage` core). Returns `(status, section_handle, image_base)`.
pub(crate) fn load_system_image(
    wide: &[u16],
    loaded_base: Option<&[u16]>,
    load_flags: u32,
    want_section: bool,
) -> (
    nk_ntabi::status::NTSTATUS,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
) {
    use nk_ntabi::status::*;
    /// `MM_LOAD_IMAGE_IN_SESSION` (`win32k.sys` passes `0x8000_0001`).
    const MM_LOAD_SESSION: u32 = 0x1;
    let path = alloc::string::String::from_utf16_lossy(wide);
    let source_leaf = path.rsplit('\\').next().unwrap_or(&path);
    let reg_name = match loaded_base {
        Some(lw) => {
            let s = alloc::string::String::from_utf16_lossy(lw);
            if s.is_empty() {
                alloc::string::String::from(source_leaf)
            } else {
                s
            }
        }
        None => alloc::string::String::from(source_leaf),
    };
    if reg_name.is_empty() {
        return (
            STATUS_INVALID_PARAMETER,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
    }
    let session_load =
        (load_flags & MM_LOAD_SESSION) != 0 || crate::loader::is_session_image(&reg_name);
    if session_load && crate::process::session::current_session_id().is_some() {
        let bytes = if crate::loader::is_session_image(&reg_name) {
            alloc::borrow::Cow::Borrowed(&[][..])
        } else {
            let Some(b) = crate::loader::read_system_image_bytes(&path) else {
                return (
                    STATUS_OBJECT_NAME_NOT_FOUND,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                );
            };
            b
        };
        let (image, already_in_session) = match crate::loader::load_session(&reg_name, &bytes) {
            Ok(res) => res,
            Err(e) => return (e.status(), core::ptr::null_mut(), core::ptr::null_mut()),
        };
        let base = core::ptr::with_exposed_provenance_mut(crate::rt::usize_from_u64(image.base));
        if already_in_session {
            return (STATUS_IMAGE_ALREADY_LOADED, core::ptr::null_mut(), base);
        }
        let section = if want_section {
            register_system_image_section(image)
        } else {
            image.keep_resident();
            core::ptr::null_mut()
        };
        return (STATUS_SUCCESS, section, base);
    }
    if let Some(existing) = crate::loader::module_named(&reg_name) {
        let base = core::ptr::with_exposed_provenance_mut(crate::rt::usize_from_u64(existing.base));
        return (STATUS_IMAGE_ALREADY_LOADED, core::ptr::null_mut(), base);
    }
    let Some(bytes) = crate::loader::read_system_image_bytes(&path) else {
        return (
            STATUS_OBJECT_NAME_NOT_FOUND,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
    };
    let image = match crate::loader::load(&reg_name, &bytes) {
        Ok(img) => img,
        Err(e) => return (e.status(), core::ptr::null_mut(), core::ptr::null_mut()),
    };
    let base = core::ptr::with_exposed_provenance_mut(crate::rt::usize_from_u64(image.base));
    let section = if want_section {
        register_system_image_section(image)
    } else {
        image.keep_resident();
        core::ptr::null_mut()
    };
    (STATUS_SUCCESS, section, base)
}

/// Live system-image sections allocated by [`load_system_image`] and indexed by
/// their opaque heap address so unloading validates ownership and prevents
/// bogus-pointer or double-unload frees.
#[expect(
    clippy::vec_box,
    reason = "Box provides a stable non-null kernel address as the opaque section handle"
)]
static LOADED_SYSTEM_IMAGES: crate::kcore::SpinLock<
    alloc::vec::Vec<alloc::boxed::Box<crate::loader::Image>>,
> = crate::kcore::SpinLock::new(crate::kcore::Rank::TableLeaf, alloc::vec::Vec::new());

fn register_system_image_section(image: crate::loader::Image) -> *mut core::ffi::c_void {
    let boxed = alloc::boxed::Box::new(image);
    let handle = (&raw const *boxed).cast_mut().cast::<core::ffi::c_void>();
    LOADED_SYSTEM_IMAGES.lock().push(boxed);
    handle
}

/// Unload a system image previously registered by [`load_system_image`],
/// identified by its opaque section handle address.
pub(crate) fn unload_system_image(section_addr: usize) {
    if section_addr == 0 {
        return;
    }
    let image = {
        let mut table = LOADED_SYSTEM_IMAGES.lock();
        table
            .iter()
            .position(|b| (&raw const **b).addr() == section_addr)
            .map(|idx| table.swap_remove(idx))
    };
    if let Some(image) = image {
        // SAFETY: `image` was removed uniquely from `LOADED_SYSTEM_IMAGES`; caller
        // contract guarantees no code or pointers into the image remain live.
        unsafe { crate::loader::unload(*image) };
    }
}

#[cfg(feature = "selftest")]
/// Frames: allocate, write, free, and get the same count back.
pub(crate) fn frames_self_test() -> Result<(), &'static str> {
    let before = free_frame_count();
    let a = alloc_frames(1).ok_or("cannot allocate one frame")?;
    let b = alloc_frames(16).ok_or("cannot allocate 16 contiguous frames")?;
    if a == b || !a.is_page_aligned() || !b.is_page_aligned() {
        return Err("bad frame addresses");
    }
    let p = phys_to_virt(b);
    for i in 0..16 * PAGE_SIZE {
        // SAFETY: `i` is within the 16-page contiguous direct-map run allocated above.
        if unsafe { p.wrapping_add(i).read() } != 0 {
            return Err("frames are not zeroed");
        }
    }
    // SAFETY: last byte is inside the 16-page contiguous run exclusively owned by this test.
    unsafe { p.wrapping_add(16 * PAGE_SIZE - 1).write(0xA5) };
    if free_frame_count() != before - 17 {
        return Err("free count did not drop by 17");
    }
    // The database knows them as the kernel's.
    if pfn::state(b.checked_add_pages(PageCount::new(15)).unwrap())
        != (crate::lib::memory::pfn::Location::Active, 1, 0)
    {
        return Err("an allocated frame is not active in the PFN database");
    }
    // SAFETY: physical frames are unmapped and no longer referenced.
    unsafe { free_frames(a, 1) };
    // SAFETY: physical frames are unmapped and no longer referenced.
    unsafe { free_frames(b, 16) };
    if free_frame_count() != before {
        return Err("frames leaked");
    }
    if pfn::state(a).0 != crate::lib::memory::pfn::Location::Free {
        return Err("a freed frame is not free in the PFN database");
    }
    pfn::check()
}
