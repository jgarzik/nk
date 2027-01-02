//! The executive pool: the memory behind `ExAllocatePoolWithTag`.
//!
//! Small requests come from 1 MiB arenas managed by `crate::lib::memory::heap`,
//! as many as the pool needs, tried next fit; a request of a page or more gets
//! its own page-aligned run of frames, as drivers expect of Windows, noted in a
//! table (`crate::lib::memory::pooltab`) that grows with them. Both live in the
//! direct map, so pool memory is non-paged and physically contiguous. The
//! pool's own records are in frames of their own, never in the pool.
//!
//! Every allocation is tracked: `usage()` is what the driver-unload leak
//! check compares, and a bad or overrunning free is reported, not obeyed.

use super::{
    PAGE_SIZE, alloc_frames, alloc_frames_unzeroed, direct_to_phys, free_frames, phys_to_virt,
};
pub(super) use crate::kcore::{Rank, SpinLock};
use crate::lib::kcore::CachePadded;
use crate::lib::memory::frames::Within;
#[cfg(feature = "selftest")]
use crate::lib::memory::heap::Usage;
use crate::lib::memory::heap::{Arena, HeapError};
use crate::lib::memory::pooltab::{self, Entry};
use core::cell::UnsafeCell;
pub(super) use core::marker::PhantomData;
pub(super) use core::mem::ManuallyDrop;
pub(super) use core::ops::{Deref, DerefMut};
pub(super) use core::ptr::NonNull;
pub(super) use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use nk_ntabi::status::{NtError, STATUS_INSUFFICIENT_RESOURCES};

/// Number of per-CPU small-block pool shards.
const POOL_SHARDS: usize = 16;
/// Number of VA-hashed large-block pool shards (power of two).
const LARGE_SHARDS_COUNT: usize = 16;
/// Number of executable (`Prot::RWX`) pool shards (power of two).
const EXEC_SHARDS_COUNT: usize = 4;
/// Pages per small-block arena (256 KiB).
const ARENA_PAGES: usize = 64;
const ARENA_BYTES: usize = ARENA_PAGES * PAGE_SIZE;
/// Lock-free directory capacity (4096 x 256 KiB = 1 GiB of small arenas).
const MAX_DIR_ARENAS: usize = 4096;
/// Lock-free directory capacity for small RWX arenas (256 x 256 KiB = 64 MiB).
const MAX_EXEC_DIR_ARENAS: usize = 256;
/// Below this boot-time usable RAM threshold (16 MiB), share existing pool
/// shards before allocating additional per-CPU arenas to preserve contiguous
/// frames on constrained-memory machines.
const LOW_RAM_FRAMES: u64 = 4096;
/// Requests at least this big bypass the arenas.
const LARGE_MIN: usize = PAGE_SIZE - 64;
/// Each large-block shard's initial hash-table capacity, in slots (a power of two).
const FIRST_SLOTS: usize = 128;
/// Emergency paging-path reserve: 16 pre-allocated 1 KiB blocks for paging IRPs.
const PAGING_RESERVE_SLOTS: usize = 16;
const PAGING_RESERVE_BLOCK: usize = 1024;

/// A growable array of `T` in frames of its own, never in the pool it
/// keeps: the pool's own records, which grow with it.
struct FrameVec<T> {
    ptr: *mut T,
    cap: usize,
    len: usize,
}

// SAFETY: the array is reached only under the pool's lock.
unsafe impl<T: Send> Send for FrameVec<T> {}

impl<T> FrameVec<T> {
    const fn new() -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            cap: 0,
            len: 0,
        }
    }

    fn pages(cap: usize) -> usize {
        (cap * size_of::<T>()).div_ceil(PAGE_SIZE)
    }

    /// The frames the array holds.
    #[cfg(feature = "selftest")]
    fn frames(&self) -> usize {
        Self::pages(self.cap)
    }

    /// Room for at least `cap` elements, the first `len` moved; the new
    /// part is zeroed. False without frames, the array unchanged.
    fn reserve(&mut self, cap: usize) -> bool {
        if cap <= self.cap {
            return true;
        }
        let Some(pa) = alloc_frames(Self::pages(cap)) else {
            return false;
        };
        let fresh = phys_to_virt(pa).cast::<T>();
        if !self.ptr.is_null() {
            // SAFETY: fresh, zeroed frames for `cap` elements; copy `len` elements bitwise.
            unsafe { core::ptr::copy_nonoverlapping(self.ptr, fresh, self.len) };
            // SAFETY: old array was copied into `fresh` and is no longer referenced.
            unsafe { free_frames(direct_to_phys(self.ptr.addr()), Self::pages(self.cap)) };
        }
        self.ptr = fresh;
        self.cap = PAGE_SIZE * Self::pages(cap) / size_of::<T>();
        true
    }

    fn as_slice(&self) -> &[T] {
        if self.ptr.is_null() {
            return &[];
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "NK-owned pool FrameVec backing under POOL lock"
        )]
        // SAFETY: `len` initialised elements.
        unsafe {
            core::slice::from_raw_parts(self.ptr, self.len)
        }
    }

    fn as_mut_slice(&mut self) -> &mut [T] {
        if self.ptr.is_null() {
            return &mut [];
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "NK-owned pool FrameVec backing under POOL lock"
        )]
        // SAFETY: `len` initialised elements, under the pool's lock.
        unsafe {
            core::slice::from_raw_parts_mut(self.ptr, self.len)
        }
    }
}

/// Per-shard small-block arenas.
struct Shard {
    /// Each arena with the address its offsets are relative to, in order
    /// of address.
    arenas: FrameVec<(usize, Arena)>,
    /// The arena that last had room: the next request starts there.
    hint: usize,
}

impl Shard {
    const fn new() -> Self {
        Self {
            arenas: FrameVec::new(),
            hint: 0,
        }
    }

    /// Insert a newly allocated arena into `self`, keeping arenas sorted by
    /// base address. Returns its index, or `None` if metadata reservation failed.
    fn insert_arena(&mut self, base: usize, arena: Arena) -> Option<usize> {
        let len = self.arenas.len;
        if !self.arenas.reserve(len + 1) {
            return None;
        }
        let at = self.arenas.as_slice().partition_point(|(b, _)| *b < base);
        let p = self.arenas.ptr;
        let src = p.wrapping_add(at);
        let dst = p.wrapping_add(at + 1);
        // SAFETY: room was reserved for `len + 1` elements; shift tail right by one.
        unsafe { core::ptr::copy(src, dst, len - at) };
        // SAFETY: `src` is now an uninitialized slot ready for the new arena entry.
        unsafe { src.write((base, arena)) };
        self.arenas.len = len + 1;
        Some(at)
    }

    /// The arena holding `addr`.
    fn arena_of(&mut self, addr: usize) -> Option<&mut (usize, Arena)> {
        let arenas = self.arenas.as_mut_slice();
        let at = arenas.partition_point(|(b, _)| *b <= addr).checked_sub(1)?;
        let entry = &mut arenas[at];
        (addr < entry.0 + entry.1.len()).then_some(entry)
    }
}

/// Large-block hash table shard, locked independently of small-block shards
/// and sibling large-block shards.
struct LargePool {
    /// All `cap` slots in use as the open-addressed table, `len` counting entries.
    large: FrameVec<Entry>,
}

impl LargePool {
    const fn new() -> Self {
        Self {
            large: FrameVec::new(),
        }
    }
}

static SHARDS: [CachePadded<SpinLock<Shard>>; POOL_SHARDS] =
    [const { CachePadded::new(SpinLock::new(Rank::Pool, Shard::new())) }; POOL_SHARDS];

static LARGE_SHARDS: [CachePadded<SpinLock<LargePool>>; LARGE_SHARDS_COUNT] =
    [const { CachePadded::new(SpinLock::new(Rank::Pool, LargePool::new())) }; LARGE_SHARDS_COUNT];

/// Route a page-aligned large-block direct-map address to its owning
/// [`LARGE_SHARDS`] bucket.
#[inline]
const fn large_shard_idx(addr: usize) -> usize {
    let mixed = (addr >> 12).wrapping_mul(0x9E37_79B9) >> 24;
    mixed & (LARGE_SHARDS_COUNT - 1)
}

// ATOMIC(protocol(Pool Arena Directory)): monotonic claim index for published arenas
static ARENA_CLAIM: AtomicUsize = AtomicUsize::new(0);
// ATOMIC(protocol(Pool Arena Directory)): upper bound of published arena slots
static ARENA_HIGH: AtomicUsize = AtomicUsize::new(0);
// ATOMIC(protocol(Pool Arena Directory)): base VA of each published small-block arena (0 = empty)
static ARENA_BASES: [AtomicUsize; MAX_DIR_ARENAS] = [const { AtomicUsize::new(0) }; MAX_DIR_ARENAS];
// ATOMIC(protocol(Pool Arena Directory)): owning shard index for each published arena
static ARENA_SHARDS: [AtomicU8; MAX_DIR_ARENAS] = [const { AtomicU8::new(0) }; MAX_DIR_ARENAS];

fn register_arena(base: usize, shard_idx: usize) {
    let slot = ARENA_CLAIM.fetch_add(1, Ordering::Release);
    if slot < MAX_DIR_ARENAS {
        ARENA_SHARDS[slot].store(u8::try_from(shard_idx).unwrap_or(0), Ordering::Relaxed);
        ARENA_BASES[slot].store(base, Ordering::Release);
        ARENA_HIGH.fetch_max(slot + 1, Ordering::Release);
    }
}

fn lookup_arena_shard(addr: usize) -> Option<usize> {
    let n = ARENA_HIGH.load(Ordering::Acquire).min(MAX_DIR_ARENAS);
    for i in 0..n {
        let base = ARENA_BASES[i].load(Ordering::Acquire);
        if base != 0 && addr >= base && addr < base + ARENA_BYTES {
            return Some(ARENA_SHARDS[i].load(Ordering::Relaxed) as usize);
        }
    }
    None
}

#[inline]
fn arena_dir_overflowed() -> bool {
    ARENA_CLAIM.load(Ordering::Acquire) > MAX_DIR_ARENAS
}

/// Static backing storage for [`PAGING_RESERVE`], accessed exclusively per-slot
/// under [`PAGING_RESERVE`] slot ownership.
#[repr(C, align(64))]
struct ReserveStorage(UnsafeCell<[[u8; PAGING_RESERVE_BLOCK]; PAGING_RESERVE_SLOTS]>);

// SAFETY: individual slots are exclusively owned between reserve alloc and free,
// synchronized by `PAGING_RESERVE`.
unsafe impl Sync for ReserveStorage {}

static PAGING_RESERVE_BUF: ReserveStorage = ReserveStorage(UnsafeCell::new(
    [[0u8; PAGING_RESERVE_BLOCK]; PAGING_RESERVE_SLOTS],
));

struct PagingReserve {
    in_use: [bool; PAGING_RESERVE_SLOTS],
    sizes: [usize; PAGING_RESERVE_SLOTS],
    tags: [u32; PAGING_RESERVE_SLOTS],
}

static PAGING_RESERVE: SpinLock<PagingReserve> = SpinLock::new(
    Rank::Pool,
    PagingReserve {
        in_use: [false; PAGING_RESERVE_SLOTS],
        sizes: [0; PAGING_RESERVE_SLOTS],
        tags: [0; PAGING_RESERVE_SLOTS],
    },
);

/// If `addr` falls inside the static paging reserve buffer, return `Some(slot)`
/// if it is the exact start of slot `slot`, or `Some(usize::MAX)` if interior.
fn paging_reserve_slot(addr: usize) -> Option<usize> {
    let base = PAGING_RESERVE_BUF.0.get() as usize;
    let total = PAGING_RESERVE_SLOTS * PAGING_RESERVE_BLOCK;
    if addr < base || addr >= base + total {
        return None;
    }
    let off = addr - base;
    if off.is_multiple_of(PAGING_RESERVE_BLOCK) {
        Some(off / PAGING_RESERVE_BLOCK)
    } else {
        Some(usize::MAX)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolError {
    /// The pointer was not returned by `alloc`, or was already freed.
    NotAllocated,
    /// The allocation was written past its end.
    Overrun { tag: u32, size: usize },
}

impl LargePool {
    /// The large-block table's slots, all of them.
    fn slots(&mut self) -> &mut [Entry] {
        if self.large.ptr.is_null() {
            return &mut [];
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "NK-owned large-block hash table backing under LARGE_POOL lock"
        )]
        // SAFETY: the table's `cap` slots are initialised (zeroed frames
        // are empty entries), under the large pool's lock.
        unsafe {
            core::slice::from_raw_parts_mut(self.large.ptr, self.large.cap)
        }
    }

    /// Ensure room for one more large block, doubling and rehashing the shard's
    /// table when it exceeds 75% load. Returns `Ok(old_table)` where `old_table`
    /// holds any replaced backing frames to free outside the shard lock.
    fn room_for_large(&mut self) -> Result<Option<(super::Pa, usize)>, ()> {
        let (cap, used) = (self.large.cap, self.large.len);
        if cap != 0 && !pooltab::full(cap, used) {
            return Ok(None);
        }
        let want = if cap == 0 { FIRST_SLOTS } else { cap * 2 };
        let mut bigger = FrameVec::<Entry>::new();
        if !bigger.reserve(want) {
            return Err(());
        }
        // The table hashes over a power of two: use exactly `want` slots.
        bigger.cap = want;
        bigger.len = used;
        #[expect(
            clippy::disallowed_methods,
            reason = "exclusively owned fresh large-block hash table during rehash"
        )]
        // SAFETY: `want` zeroed slots in the new frames.
        let to = unsafe { core::slice::from_raw_parts_mut(bigger.ptr, want) };
        pooltab::rehash(self.slots(), to);
        let old = core::mem::replace(&mut self.large, bigger);
        let stale = (!old.ptr.is_null()).then(|| {
            (
                direct_to_phys(old.ptr.addr()),
                FrameVec::<Entry>::pages(old.cap),
            )
        });
        Ok(stale)
    }
}

fn alloc_large(size: usize, tag: u32, within: Option<&Within>) -> *mut u8 {
    let pages = size.div_ceil(PAGE_SIZE);
    // Allocate and zero physical frames OUTSIDE any `LARGE_SHARDS` lock.
    let frames = match within {
        Some(within) => super::alloc_frames_within(pages, within),
        None => alloc_frames(pages),
    };
    let Some(pa) = frames else {
        return core::ptr::null_mut();
    };
    let addr = phys_to_virt(pa);
    let idx = large_shard_idx(addr as usize);
    let old_table = {
        let mut pool = LARGE_SHARDS[idx].lock();
        let Ok(stale) = pool.room_for_large() else {
            drop(pool);
            // SAFETY: freshly allocated frames were never published to any caller.
            unsafe { free_frames(pa, pages) };
            return core::ptr::null_mut();
        };
        pooltab::insert(
            pool.slots(),
            Entry {
                addr: addr as usize,
                pages,
                size,
                tag,
            },
        );
        pool.large.len += 1;
        stale
    };
    if let Some((old_pa, old_pages)) = old_table {
        // SAFETY: replaced hash-table frames were copied into `bigger` and detached.
        unsafe { free_frames(old_pa, old_pages) };
    }
    addr
}

/// Try allocating `size` bytes from any existing arena in `shard_idx`.
fn try_alloc_in_shard(shard_idx: usize, size: usize, tag: u32) -> *mut u8 {
    let mut shard = SHARDS[shard_idx].lock();
    let count = shard.arenas.len;
    let first = shard.hint;
    for step in 0..count {
        let at = (first + step) % count;
        let (_, arena) = &mut shard.arenas.as_mut_slice()[at];
        if let Some(off) = arena.alloc(size, tag) {
            // SAFETY: `off` lies inside the arena's `[base, base + len)` allocation.
            let block = unsafe { arena.base().add(off) };
            shard.hint = at;
            return block;
        }
    }
    core::ptr::null_mut()
}

/// Scan all other shards (`!= skip_shard`) for existing free space before
/// growing or failing under memory pressure.
fn try_alloc_other_shards(skip_shard: usize, size: usize, tag: u32) -> *mut u8 {
    for step in 1..POOL_SHARDS {
        let ptr = try_alloc_in_shard((skip_shard + step) % POOL_SHARDS, size, tag);
        if !ptr.is_null() {
            return ptr;
        }
    }
    core::ptr::null_mut()
}

/// Allocate `size` bytes labelled `tag`. Null if memory is exhausted.
/// The contents are unspecified, as with the Windows routine.
pub(crate) fn alloc(size: usize, tag: u32) -> *mut u8 {
    if size >= LARGE_MIN {
        return alloc_large(size, tag, None);
    }
    let shard_idx = (crate::kcore::pcr::current_processor() as usize) % POOL_SHARDS;
    let fast = try_alloc_in_shard(shard_idx, size, tag);
    if !fast.is_null() {
        return fast;
    }
    // On memory-constrained systems, reuse free space in sibling shards before
    // carving out a brand-new per-CPU arena.
    if super::total_usable_frames() < LOW_RAM_FRAMES {
        let shared = try_alloc_other_shards(shard_idx, size, tag);
        if !shared.is_null() {
            return shared;
        }
    }
    // Allocate a fresh small-block arena OUTSIDE the shard lock.
    let Some(pa) = alloc_frames_unzeroed(ARENA_PAGES) else {
        return try_alloc_other_shards(shard_idx, size, tag);
    };
    let base = phys_to_virt(pa);
    // SAFETY: these frames were just allocated for this arena and are
    // never freed; `Arena` accesses only headers and guard bytes via raw
    // pointers, never aliasing live allocations handed out by `alloc`.
    let arena = unsafe { Arena::from_raw_parts(base, ARENA_BYTES) };
    let mut shard = SHARDS[shard_idx].lock();
    let Some(at) = shard.insert_arena(base as usize, arena) else {
        drop(shard);
        // SAFETY: arena was never inserted or published; frames are exclusively owned.
        unsafe { free_frames(pa, ARENA_PAGES) };
        return core::ptr::null_mut();
    };
    register_arena(base as usize, shard_idx);
    shard.hint = at;
    let (_, arena) = &mut shard.arenas.as_mut_slice()[at];
    arena.alloc(size, tag).map_or(core::ptr::null_mut(), |off| {
        // SAFETY: `off` lies inside the arena's `[base, base + len)` allocation.
        unsafe { arena.base().add(off) }
    })
}

/// Allocate `size` bytes labelled `tag` as whole, zeroed pages whose
/// frames are one run where `within` allows. Null if there is no such
/// run free. The block is freed like any other.
fn alloc_contiguous(size: usize, tag: u32, within: &Within) -> *mut u8 {
    alloc_large(size.max(1), tag, Some(within))
}

/// Allocate `size` zeroed bytes directly from the emergency [`PAGING_RESERVE`].
/// Returns null if `size > PAGING_RESERVE_BLOCK` or all emergency slots are busy.
pub(crate) fn alloc_from_paging_reserve_only(size: usize, tag: u32) -> *mut u8 {
    if size == 0 || size > PAGING_RESERVE_BLOCK {
        return core::ptr::null_mut();
    }
    let slot = {
        let mut r = PAGING_RESERVE.lock();
        let Some(idx) = r.in_use.iter().position(|&used| !used) else {
            return core::ptr::null_mut();
        };
        r.in_use[idx] = true;
        r.sizes[idx] = size;
        r.tags[idx] = tag;
        idx
    };
    // SAFETY: `slot < PAGING_RESERVE_SLOTS` is exclusively owned while `in_use[slot]` is true.
    let ptr = unsafe { (*PAGING_RESERVE_BUF.0.get())[slot].as_mut_ptr() };
    // SAFETY: `size <= PAGING_RESERVE_BLOCK` bytes in the exclusively owned slot.
    unsafe { core::ptr::write_bytes(ptr, 0, size) };
    ptr
}

/// Large RWX executable pool entry backed by a dynamic `Prot::RWX` mapping.
#[derive(Clone, Copy)]
struct ExecLarge {
    va: usize,
    pa: super::Pa,
    pages: usize,
    size: usize,
    tag: u32,
}

/// Large RWX executable pool shard backed by dynamic `Prot::RWX` mappings.
struct ExecLargeShard {
    large: FrameVec<ExecLarge>,
}

impl ExecLargeShard {
    const fn new() -> Self {
        Self {
            large: FrameVec::new(),
        }
    }

    fn insert_large(&mut self, entry: ExecLarge) -> bool {
        let len = self.large.len;
        if !self.large.reserve(len + 1) {
            return false;
        }
        // SAFETY: room reserved for `len + 1` elements.
        unsafe { self.large.ptr.wrapping_add(len).write(entry) };
        self.large.len = len + 1;
        true
    }

    fn remove_large(&mut self, addr: usize) -> Option<ExecLarge> {
        let slice = self.large.as_mut_slice();
        let pos = slice.iter().position(|e| e.va == addr)?;
        let entry = slice[pos];
        let last = slice.len() - 1;
        if pos != last {
            slice[pos] = slice[last];
        }
        self.large.len = last;
        Some(entry)
    }
}

/// Sharded small RWX executable pool arenas (`NonPagedPoolExecute`).
static EXEC_SHARDS: [CachePadded<SpinLock<Shard>>; EXEC_SHARDS_COUNT] =
    [const { CachePadded::new(SpinLock::new(Rank::Pool, Shard::new())) }; EXEC_SHARDS_COUNT];

/// Sharded large RWX executable pool metadata, routed by dynamic VA hash.
static EXEC_LARGE_SHARDS: [CachePadded<SpinLock<ExecLargeShard>>; EXEC_SHARDS_COUNT] =
    [const { CachePadded::new(SpinLock::new(Rank::Pool, ExecLargeShard::new())) };
        EXEC_SHARDS_COUNT];

// ATOMIC(protocol(Pool Arena Directory)): monotonic claim index for published RWX arenas
static EXEC_ARENA_CLAIM: AtomicUsize = AtomicUsize::new(0);
// ATOMIC(protocol(Pool Arena Directory)): upper bound of published RWX arena slots
static EXEC_ARENA_HIGH: AtomicUsize = AtomicUsize::new(0);
// ATOMIC(protocol(Pool Arena Directory)): base VA of each published RWX arena (0 = empty)
static EXEC_ARENA_BASES: [AtomicUsize; MAX_EXEC_DIR_ARENAS] =
    [const { AtomicUsize::new(0) }; MAX_EXEC_DIR_ARENAS];
// ATOMIC(protocol(Pool Arena Directory)): owning EXEC_SHARDS index for each published RWX arena
static EXEC_ARENA_SHARDS: [AtomicU8; MAX_EXEC_DIR_ARENAS] =
    [const { AtomicU8::new(0) }; MAX_EXEC_DIR_ARENAS];

fn register_exec_arena(base: usize, shard_idx: usize) {
    let slot = EXEC_ARENA_CLAIM.fetch_add(1, Ordering::Release);
    if slot < MAX_EXEC_DIR_ARENAS {
        EXEC_ARENA_SHARDS[slot].store(u8::try_from(shard_idx).unwrap_or(0), Ordering::Relaxed);
        EXEC_ARENA_BASES[slot].store(base, Ordering::Release);
        EXEC_ARENA_HIGH.fetch_max(slot + 1, Ordering::Release);
    }
}

fn lookup_exec_arena_shard(addr: usize) -> Option<usize> {
    let n = EXEC_ARENA_HIGH
        .load(Ordering::Acquire)
        .min(MAX_EXEC_DIR_ARENAS);
    for i in 0..n {
        let base = EXEC_ARENA_BASES[i].load(Ordering::Acquire);
        if base != 0 && addr >= base && addr < base + ARENA_BYTES {
            return Some(EXEC_ARENA_SHARDS[i].load(Ordering::Relaxed) as usize);
        }
    }
    None
}

#[inline]
fn exec_arena_dir_overflowed() -> bool {
    EXEC_ARENA_CLAIM.load(Ordering::Acquire) > MAX_EXEC_DIR_ARENAS
}

#[inline]
const fn exec_large_shard_idx(addr: usize) -> usize {
    let mixed = (addr >> 12).wrapping_mul(0x9E37_79B9) >> 24;
    mixed & (EXEC_SHARDS_COUNT - 1)
}

fn try_alloc_exec_in_shard(shard_idx: usize, size: usize, tag: u32) -> *mut u8 {
    let mut shard = EXEC_SHARDS[shard_idx].lock();
    let count = shard.arenas.len;
    let first = shard.hint;
    for step in 0..count {
        let at = (first + step) % count;
        let (_, arena) = &mut shard.arenas.as_mut_slice()[at];
        if let Some(off) = arena.alloc(size, tag) {
            // SAFETY: `off` lies inside the arena's `[base, base + len)` allocation.
            let block = unsafe { arena.base().add(off) };
            shard.hint = at;
            return block;
        }
    }
    core::ptr::null_mut()
}

fn try_alloc_exec_other_shards(skip_shard: usize, size: usize, tag: u32) -> *mut u8 {
    for step in 1..EXEC_SHARDS_COUNT {
        let ptr = try_alloc_exec_in_shard((skip_shard + step) % EXEC_SHARDS_COUNT, size, tag);
        if !ptr.is_null() {
            return ptr;
        }
    }
    core::ptr::null_mut()
}

/// True iff WDK `POOL_TYPE` requests executable non-paged pool (`NonPagedPool` /
/// `NonPagedPoolExecute` / `NonPagedPoolCacheAligned`, without `Nx` or `Paged`).
#[inline]
pub(super) const fn is_exec_pool_type(pool_type: u32) -> bool {
    (pool_type & 0x200) == 0 && (pool_type & 1) == 0
}

/// True iff WDK `POOL_TYPE` requests cache-line alignment (bit 2, e.g.
/// `NonPagedPoolCacheAligned` = 4, `PagedPoolCacheAligned` = 5,
/// `NonPagedPoolNxCacheAligned` = 516).
#[inline]
pub(super) const fn is_cache_aligned_pool_type(pool_type: u32) -> bool {
    (pool_type & 4) != 0
}

fn alloc_exec_large(size: usize, tag: u32) -> *mut u8 {
    use crate::lib::memory::pt::Prot;
    let pages = size.div_ceil(PAGE_SIZE);
    let Some(pa) = alloc_frames(pages) else {
        return core::ptr::null_mut();
    };
    let Some(mapping) = super::map::KernelMapping::map_contiguous(pa, pages, Prot::RWX) else {
        // SAFETY: freshly allocated frames were never published.
        unsafe { free_frames(pa, pages) };
        return core::ptr::null_mut();
    };
    let va = crate::rt::usize_from_u64(mapping.va());
    let mut ep = EXEC_LARGE_SHARDS[exec_large_shard_idx(va)].lock();
    if !ep.insert_large(ExecLarge {
        va,
        pa,
        pages,
        size,
        tag,
    }) {
        drop(ep);
        drop(mapping);
        // SAFETY: mapping was unmapped above; frames are exclusively owned.
        unsafe { free_frames(pa, pages) };
        return core::ptr::null_mut();
    }
    let _ = mapping.into_raw();
    core::ptr::with_exposed_provenance_mut(va)
}

/// Allocate `size` bytes at cache-line (4 KiB page) alignment for
/// `POOL_FLAG_CACHE_ALIGNED`, preserving exact `size` for
/// `ExQueryPoolBlockSize`.
pub(super) fn alloc_cache_aligned(size: usize, tag: u32, exec: bool) -> *mut u8 {
    if exec {
        alloc_exec_large(size.max(1), tag)
    } else {
        alloc_large(size.max(1), tag, None)
    }
}

/// Allocate `size` bytes of executable (`Prot::RWX`) non-paged pool labelled `tag`.
/// Returns null if memory or dynamic kernel VA is exhausted.
pub(crate) fn alloc_exec(size: usize, tag: u32) -> *mut u8 {
    use crate::lib::memory::pt::Prot;
    if size >= LARGE_MIN {
        return alloc_exec_large(size, tag);
    }
    let shard_idx = (crate::kcore::pcr::current_processor() as usize) % EXEC_SHARDS_COUNT;
    let fast = try_alloc_exec_in_shard(shard_idx, size, tag);
    if !fast.is_null() {
        return fast;
    }
    if super::total_usable_frames() < LOW_RAM_FRAMES {
        let shared = try_alloc_exec_other_shards(shard_idx, size, tag);
        if !shared.is_null() {
            return shared;
        }
    }
    // Allocate and RWX-map a fresh 256 KiB arena OUTSIDE any `EXEC_SHARDS` lock.
    let Some(pa) = alloc_frames_unzeroed(ARENA_PAGES) else {
        return try_alloc_exec_other_shards(shard_idx, size, tag);
    };
    let Some(mapping) = super::map::KernelMapping::map_contiguous(pa, ARENA_PAGES, Prot::RWX)
    else {
        // SAFETY: freshly allocated frames were never published.
        unsafe { free_frames(pa, ARENA_PAGES) };
        return try_alloc_exec_other_shards(shard_idx, size, tag);
    };
    let base_va = crate::rt::usize_from_u64(mapping.va());
    let base: *mut u8 = core::ptr::with_exposed_provenance_mut(base_va);
    // SAFETY: newly RWX-mapped arena exclusively owned by `EXEC_SHARDS` for kernel lifetime.
    let arena = unsafe { Arena::from_raw_parts(base, ARENA_BYTES) };
    let mut shard = EXEC_SHARDS[shard_idx].lock();
    let Some(at) = shard.insert_arena(base_va, arena) else {
        drop(shard);
        drop(mapping);
        // SAFETY: arena was never inserted; mapping dropped above.
        unsafe { free_frames(pa, ARENA_PAGES) };
        return core::ptr::null_mut();
    };
    let _ = mapping.into_raw();
    register_exec_arena(base_va, shard_idx);
    shard.hint = at;
    let (_, arena) = &mut shard.arenas.as_mut_slice()[at];
    arena.alloc(size, tag).map_or(core::ptr::null_mut(), |off| {
        // SAFETY: `off` lies inside the arena's `[base, base + len)` allocation.
        unsafe { arena.base().add(off) }
    })
}

/// Allocate `size` zeroed bytes for paging-path I/O (such as swap-out/page-in
/// IRPs), falling back to the emergency [`PAGING_RESERVE`] if normal pool is
/// exhausted.
pub(crate) fn alloc_paging_reserve_zeroed(size: usize, tag: u32) -> *mut u8 {
    let ptr = alloc_zeroed(size, tag);
    if !ptr.is_null() {
        return ptr;
    }
    alloc_from_paging_reserve_only(size, tag)
}

/// Free an allocation. Returns its size and tag.
///
/// # Safety
/// `ptr` must be a live allocation from [`alloc`], [`alloc_zeroed`],
/// [`alloc_contiguous`], or [`alloc_paging_reserve_zeroed`] that has not
/// already been freed and has no remaining live references or pointers
/// dereferencing it.
pub(crate) unsafe fn free(ptr: *mut u8) -> Result<(usize, u32), PoolError> {
    let addr = ptr as usize;
    if super::map::is_dynamic_va(addr as u64) {
        if let Some(shard_idx) = lookup_exec_arena_shard(addr) {
            let mut shard = EXEC_SHARDS[shard_idx].lock();
            let (base, arena) = shard.arena_of(addr).ok_or(PoolError::NotAllocated)?;
            return arena.free(addr - *base).map_err(|e| match e {
                HeapError::Overrun { tag, size } => PoolError::Overrun { tag, size },
                HeapError::NotAllocated | HeapError::Corrupt => PoolError::NotAllocated,
            });
        }
        let large = EXEC_LARGE_SHARDS[exec_large_shard_idx(addr)]
            .lock()
            .remove_large(addr);
        if let Some(l) = large {
            // SAFETY: `l.va`/`l.pages` came from `KernelMapping::map_contiguous` in `alloc_exec`.
            drop(unsafe { super::map::KernelMapping::from_raw_mapped(l.va as u64, l.pages) });
            // SAFETY: mapping was unmapped above; physical frames are exclusively owned.
            unsafe { free_frames(l.pa, l.pages) };
            return Ok((l.size, l.tag));
        }
        if exec_arena_dir_overflowed() {
            for s in &EXEC_SHARDS {
                let mut shard = s.lock();
                if let Some((base, arena)) = shard.arena_of(addr) {
                    return arena.free(addr - *base).map_err(|e| match e {
                        HeapError::Overrun { tag, size } => PoolError::Overrun { tag, size },
                        HeapError::NotAllocated | HeapError::Corrupt => PoolError::NotAllocated,
                    });
                }
            }
        }
        return Err(PoolError::NotAllocated);
    }
    if let Some(slot) = paging_reserve_slot(addr) {
        if slot >= PAGING_RESERVE_SLOTS {
            return Err(PoolError::NotAllocated);
        }
        let mut r = PAGING_RESERVE.lock();
        if !r.in_use[slot] {
            return Err(PoolError::NotAllocated);
        }
        r.in_use[slot] = false;
        return Ok((r.sizes[slot], r.tags[slot]));
    }
    if let Some(shard_idx) = lookup_arena_shard(addr) {
        let mut shard = SHARDS[shard_idx].lock();
        let (base, arena) = shard.arena_of(addr).ok_or(PoolError::NotAllocated)?;
        return arena.free(addr - *base).map_err(|e| match e {
            HeapError::Overrun { tag, size } => PoolError::Overrun { tag, size },
            HeapError::NotAllocated | HeapError::Corrupt => PoolError::NotAllocated,
        });
    }
    let removed = {
        let mut pool = LARGE_SHARDS[large_shard_idx(addr)].lock();
        let entry = pooltab::remove(pool.slots(), addr);
        if entry.is_some() {
            pool.large.len -= 1;
        }
        entry
    };
    if let Some(l) = removed {
        // SAFETY: `l.pages` frames were allocated exclusively for `ptr`; freed outside lock.
        unsafe { free_frames(direct_to_phys(ptr.addr()), l.pages) };
        return Ok((l.size, l.tag));
    }
    if arena_dir_overflowed() {
        for s in &SHARDS {
            let mut shard = s.lock();
            if let Some((base, arena)) = shard.arena_of(addr) {
                return arena.free(addr - *base).map_err(|e| match e {
                    HeapError::Overrun { tag, size } => PoolError::Overrun { tag, size },
                    HeapError::NotAllocated | HeapError::Corrupt => PoolError::NotAllocated,
                });
            }
        }
    }
    Err(PoolError::NotAllocated)
}

/// Size and tag of the live allocation at `addr`, if it is one.
pub(crate) fn info(addr: usize) -> Option<(usize, u32)> {
    if super::map::is_dynamic_va(addr as u64) {
        if let Some(shard_idx) = lookup_exec_arena_shard(addr) {
            let mut shard = EXEC_SHARDS[shard_idx].lock();
            let (base, arena) = shard.arena_of(addr)?;
            return arena.info(addr - *base).ok();
        }
        {
            let ep = EXEC_LARGE_SHARDS[exec_large_shard_idx(addr)].lock();
            if let Some(e) = ep.large.as_slice().iter().find(|e| e.va == addr) {
                return Some((e.size, e.tag));
            }
        }
        if exec_arena_dir_overflowed() {
            for s in &EXEC_SHARDS {
                let mut shard = s.lock();
                if let Some((base, arena)) = shard.arena_of(addr) {
                    return arena.info(addr - *base).ok();
                }
            }
        }
        return None;
    }
    if let Some(slot) = paging_reserve_slot(addr) {
        if slot >= PAGING_RESERVE_SLOTS {
            return None;
        }
        let r = PAGING_RESERVE.lock();
        return r.in_use[slot].then_some((r.sizes[slot], r.tags[slot]));
    }
    if let Some(shard_idx) = lookup_arena_shard(addr) {
        let mut shard = SHARDS[shard_idx].lock();
        let (base, arena) = shard.arena_of(addr)?;
        return arena.info(addr - *base).ok();
    }
    {
        let mut pool = LARGE_SHARDS[large_shard_idx(addr)].lock();
        if let Some(at) = pooltab::find(pool.slots(), addr) {
            let l = pool.slots()[at];
            return Some((l.size, l.tag));
        }
    }
    if arena_dir_overflowed() {
        for s in &SHARDS {
            let mut shard = s.lock();
            if let Some((base, arena)) = shard.arena_of(addr) {
                return arena.info(addr - *base).ok();
            }
        }
    }
    None
}

/// Allocate `size` zeroed bytes. Null if memory is exhausted.
pub(crate) fn alloc_zeroed(size: usize, tag: u32) -> *mut u8 {
    let ptr = alloc(size, tag);
    if !ptr.is_null() {
        // SAFETY: `ptr` is a fresh allocation of `size` bytes.
        unsafe { core::ptr::write_bytes(ptr, 0, size) };
    }
    ptr
}

#[cfg(feature = "selftest")]
/// Live allocations: how many, and how many bytes were asked for.
pub(crate) fn usage() -> Usage {
    let mut total = Usage::default();
    for s in &SHARDS {
        let shard = s.lock();
        for (_, arena) in shard.arenas.as_slice() {
            total.blocks += arena.usage().blocks;
            total.bytes += arena.usage().bytes;
        }
    }
    for s in &LARGE_SHARDS {
        let mut pool = s.lock();
        for l in pool.slots().iter().filter(|l| l.addr != 0) {
            total.blocks += 1;
            total.bytes += l.size;
        }
    }
    {
        let r = PAGING_RESERVE.lock();
        for i in 0..PAGING_RESERVE_SLOTS {
            if r.in_use[i] {
                total.blocks += 1;
                total.bytes += r.sizes[i];
            }
        }
    }
    for s in &EXEC_SHARDS {
        let shard = s.lock();
        for (_, arena) in shard.arenas.as_slice() {
            total.blocks += arena.usage().blocks;
            total.bytes += arena.usage().bytes;
        }
    }
    for s in &EXEC_LARGE_SHARDS {
        let ep = s.lock();
        for l in ep.large.as_slice() {
            total.blocks += 1;
            total.bytes += l.size;
        }
    }
    total
}

#[cfg(feature = "selftest")]
/// Live pool usage excluding dynamic executive worker thread storage, read
/// consistently across worker creation/retirement transitions so leak checks
/// running after `work::GROUPS` are not skewed by a worker's idle retirement.
pub(crate) fn usage_excluding_workers() -> Usage {
    loop {
        let (gen_before, in_flight_before) = crate::kcore::thread::uncounted_state();
        if in_flight_before != 0 {
            if crate::kcore::irql::current() == crate::kcore::irql::PASSIVE_LEVEL {
                crate::kcore::thread::yield_now();
            } else {
                core::hint::spin_loop();
            }
            continue;
        }
        let total = usage();
        let (worker_blocks, worker_bytes, _) = crate::kcore::thread::uncounted_storage();
        let (gen_after, in_flight_after) = crate::kcore::thread::uncounted_state();
        if in_flight_after == 0 && gen_after == gen_before {
            return Usage {
                blocks: total.blocks.saturating_sub(worker_blocks),
                bytes: total.bytes.saturating_sub(worker_bytes),
            };
        }
    }
}

#[cfg(feature = "selftest")]
/// Frames the pool holds: its arenas, which are kept once made, the
/// pages of each live block too large for an arena, and its own records
/// of both. A leak check counts blocks and bytes for what the pool hands
/// out, so it must not count these frames as lost as well: a block that
/// only grew past a page, and moved from an arena to pages of its own,
/// is not a leak, nor is the record that grew to note it.
pub(crate) fn frames() -> u64 {
    let mut arenas = 0usize;
    for s in &SHARDS {
        let shard = s.lock();
        arenas += shard.arenas.len * ARENA_PAGES + shard.arenas.frames();
    }
    let mut large_total = 0usize;
    for s in &LARGE_SHARDS {
        let mut pool = s.lock();
        let large: usize = pool
            .slots()
            .iter()
            .filter(|l| l.addr != 0)
            .map(|l| l.pages)
            .sum();
        large_total += large + pool.large.frames();
    }
    for s in &EXEC_SHARDS {
        let shard = s.lock();
        arenas += shard.arenas.len * ARENA_PAGES + shard.arenas.frames();
    }
    for s in &EXEC_LARGE_SHARDS {
        let ep = s.lock();
        let exec_large: usize = ep.large.as_slice().iter().map(|l| l.pages).sum();
        large_total += exec_large + ep.large.frames();
    }
    (arenas + large_total) as u64
}

#[cfg(feature = "selftest")]
/// Walk every arena checking headers and guard bytes.
pub(crate) fn check() -> Result<(), HeapError> {
    for s in &SHARDS {
        let shard = s.lock();
        shard
            .arenas
            .as_slice()
            .iter()
            .try_for_each(|(_, arena)| arena.walk(|_, _| {}))?;
    }
    for s in &EXEC_SHARDS {
        let shard = s.lock();
        shard
            .arenas
            .as_slice()
            .iter()
            .try_for_each(|(_, arena)| arena.walk(|_, _| {}))?;
    }
    Ok(())
}

#[cfg(feature = "selftest")]
pub(crate) fn self_test() -> Result<(), &'static str> {
    const TAG: u32 = u32::from_le_bytes(*b"NkTs");
    let before = usage();
    let small = alloc(100, TAG);
    let large = alloc(3 * PAGE_SIZE + 1, TAG);
    if small.is_null() || large.is_null() {
        return Err("allocation failed");
    }
    if small as usize % 16 != 0 || large as usize % PAGE_SIZE != 0 {
        return Err("small blocks must be 16-byte aligned and large ones page aligned");
    }
    // SAFETY: `small` was just allocated with at least 100 bytes.
    unsafe { core::ptr::write_bytes(small, 0x11, 100) };
    // SAFETY: `large` was just allocated with at least `3 * PAGE_SIZE + 1` bytes.
    unsafe { core::ptr::write_bytes(large, 0x22, 3 * PAGE_SIZE + 1) };
    let now = usage();
    if (now.blocks, now.bytes) != (before.blocks + 2, before.bytes + 100 + 3 * PAGE_SIZE + 1) {
        return Err("usage does not account for the allocations");
    }
    check().map_err(|_| "pool walk failed after in-bounds writes")?;
    // SAFETY: selftest deliberately passes an interior pointer to verify `free`
    // rejects it with `PoolError::NotAllocated`.
    if unsafe { free(small.wrapping_add(16)) } != Err(PoolError::NotAllocated) {
        return Err("free of an interior pointer was not refused");
    }
    // SAFETY: `small` and `large` were just allocated and are no longer referenced.
    let small_res = unsafe { free(small) };
    // SAFETY: `large` was just allocated and is no longer referenced.
    let large_res = unsafe { free(large) };
    if small_res != Ok((100, TAG)) || large_res != Ok((3 * PAGE_SIZE + 1, TAG)) {
        return Err("free returned the wrong size or tag");
    }
    // SAFETY: selftest deliberately tests double-free rejection on `small` and `large`.
    let small_dup = unsafe { free(small) };
    // SAFETY: selftest deliberately tests double-free rejection on `large`.
    let large_dup = unsafe { free(large) };
    if small_dup != Err(PoolError::NotAllocated) || large_dup != Err(PoolError::NotAllocated) {
        return Err("double free was not refused");
    }
    // An overrun must be reported at free time.
    let victim = alloc(24, TAG);
    // SAFETY: allocator keeps at least 8 guard bytes past the 24-byte block;
    // deliberately corrupts the first guard byte to verify overrun detection.
    unsafe { victim.wrapping_add(24).write(0) };
    // SAFETY: pool block is uniquely owned and no longer referenced.
    if unsafe { free(victim) } != Err(PoolError::Overrun { tag: TAG, size: 24 }) {
        return Err("overrun was not detected");
    }
    // More large blocks at once than the table's first size holds, and
    // more than the pool once allowed: the record grows and every block
    // is still found.
    let mut many = alloc::vec::Vec::new();
    many.try_reserve_exact(600)
        .map_err(|_| "no memory for the list")?;
    for i in 0..600 {
        let block = alloc(PAGE_SIZE, TAG ^ i);
        if block.is_null() {
            return Err("a large block was refused");
        }
        many.push(block);
    }
    for (i, &block) in (0u32..).zip(many.iter()) {
        if info(block.addr()) != Some((PAGE_SIZE, TAG ^ i)) {
            return Err("a large block's record was lost as the table grew");
        }
    }
    for block in many.drain(..) {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { free(block) }.map_err(|_| "a large block could not be freed")?;
    }
    drop(many);
    if usage() != before {
        return Err("pool leaked");
    }
    Ok(())
}

/// `POOL_QUOTA_FAIL_INSTEAD_OF_RAISE`, or'ed into the pool type.
pub(super) const QUOTA_FAIL_INSTEAD_OF_RAISE: u32 = 8;
/// `POOL_RAISE_IF_ALLOCATION_FAILURE`, or'ed into the pool type.
const RAISE_IF_ALLOCATION_FAILURE: u32 = 16;

/// Raise `STATUS_INSUFFICIENT_RESOURCES` in the routine that calls
/// this, as `ExRaiseStatus` would there. The caller holds nothing an
/// unwind would have to give back.
pub(super) fn raise_no_memory() -> ! {
    // SAFETY: raising is what the entry is for; it does not return.
    unsafe {
        crate::arch::seh::nk_entry_ExRaiseStatus(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES);
    }
    crate::debug::bugcheck(format_args!("ExRaiseStatus returned"))
}

/// Interior helper for pool allocations matching `ExAllocatePoolWithTag`
/// semantics (minimum 1 byte; raises `STATUS_INSUFFICIENT_RESOURCES` when
/// `RAISE_IF_ALLOCATION_FAILURE` is set).
pub(crate) fn alloc_with_tag(
    pool_type: u32,
    number_of_bytes: usize,
    tag: u32,
) -> *mut core::ffi::c_void {
    // Windows gives a zero-byte request a minimal block, not null.
    let len = number_of_bytes.max(1);
    let exec = is_exec_pool_type(pool_type);
    let block = if is_cache_aligned_pool_type(pool_type) {
        alloc_cache_aligned(len, tag, exec)
    } else if exec {
        alloc_exec(len, tag)
    } else {
        alloc(len, tag)
    };
    if block.is_null() && pool_type & RAISE_IF_ALLOCATION_FAILURE != 0 {
        raise_no_memory();
    }
    block.cast()
}

/// Handle a [`free`] error by bugchecking with the Windows pool stop code.
#[inline]
pub(super) fn check_free_result(addr: usize, res: Result<(usize, u32), PoolError>) {
    match res {
        Ok(_) => {}
        Err(PoolError::NotAllocated) => crate::debug::bugcheck(format_args!(
            "0x000000C2 BAD_POOL_CALLER: free of {addr:#x}, which is not a live pool block"
        )),
        Err(PoolError::Overrun { tag, size }) => crate::debug::bugcheck(format_args!(
            "0x00000019 BAD_POOL_HEADER: block {addr:#x} (tag {tag:#x}, {size} bytes) was overrun"
        )),
    }
}

/// Owned, fallibly allocated value in the executive pool under an explicit
/// 4-byte NT pool tag.
///
/// Carries a raw `NonNull<T>` pointer (not `Box<T>`'s `noalias` pointer), so
/// moving a `PoolBox<Opaque<U>>` while a driver writes through an exported raw
/// pointer is sound; allocation failure returns `STATUS_INSUFFICIENT_RESOURCES`,
/// and dropping verifies pool integrity via [`check_free_result`].
///
/// # Invariants
/// - When `size_of::<T>() > 0`, `ptr` is a uniquely owned live allocation from
///   [`alloc`] holding an initialized `T` aligned to `align_of::<T>()`.
/// - When `size_of::<T>() == 0`, `ptr` is `NonNull::dangling()`.
#[must_use]
pub(crate) struct PoolBox<T> {
    ptr: NonNull<T>,
    _marker: PhantomData<T>,
}

// SAFETY: `PoolBox<T>` uniquely owns a `T` on the executive pool; moving it
// across threads is sound whenever `T: Send`.
unsafe impl<T: Send> Send for PoolBox<T> {}
// SAFETY: sharing `&PoolBox<T>` only exposes `&T`, which is sound whenever `T: Sync`.
unsafe impl<T: Sync> Sync for PoolBox<T> {}

impl<T> PoolBox<T> {
    /// Allocate raw pool storage sized and aligned for `T` under `tag`.
    fn alloc_raw(tag: u32) -> Result<NonNull<T>, NtError> {
        const { assert!(align_of::<T>() <= PAGE_SIZE) };
        if size_of::<T>() == 0 {
            return Ok(NonNull::dangling());
        }
        if crate::rt::pool_refused() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        let size = if align_of::<T>() > 16 {
            size_of::<T>().max(PAGE_SIZE)
        } else {
            size_of::<T>()
        };
        NonNull::new(alloc(size, tag).cast::<T>())
            .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))
    }

    /// Fallibly allocate `value` in the executive pool under `tag`.
    pub(crate) fn try_new(tag: u32, value: T) -> Result<Self, NtError> {
        let ptr = Self::alloc_raw(tag)?;
        // SAFETY: `ptr` is a fresh aligned slot for `T` (or dangling for ZST).
        unsafe { ptr.as_ptr().write(value) };
        Ok(Self {
            ptr,
            _marker: PhantomData,
        })
    }

    /// Fallibly allocate a zero-initialized `T` in the executive pool under `tag`.
    pub(crate) fn try_new_zeroed(tag: u32) -> Result<Self, NtError>
    where
        T: nk_pod::FromBytes,
    {
        let ptr = Self::alloc_raw(tag)?;
        if size_of::<T>() > 0 {
            // SAFETY: `ptr` is a fresh `size_of::<T>()` allocation and `T: FromBytes`
            // guarantees all-zero bytes represent a valid `T`.
            unsafe { ptr.as_ptr().cast::<u8>().write_bytes(0, size_of::<T>()) };
        }
        Ok(Self {
            ptr,
            _marker: PhantomData,
        })
    }

    /// Raw pointer to the owned allocation.
    #[inline]
    pub(crate) const fn as_ptr(&self) -> *const T {
        self.ptr.as_ptr()
    }

    /// Raw mutable pointer to the owned allocation.
    #[inline]
    pub(crate) fn as_mut_ptr(&mut self) -> *mut T {
        self.ptr.as_ptr()
    }

    /// Consume the owner without freeing, transferring ownership to the raw pointer.
    #[inline]
    pub(crate) fn into_raw(self) -> *mut T {
        let this = ManuallyDrop::new(self);
        this.ptr.as_ptr()
    }

    /// Reclaim ownership of a raw pointer previously returned by [`Self::into_raw`].
    ///
    /// # Safety
    /// `ptr` must have come from [`PoolBox::<T>::into_raw`] (or an equivalent
    /// [`alloc`] block holding an initialized `T` with matching alignment) and
    /// must not be aliased or freed elsewhere.
    #[inline]
    pub(crate) unsafe fn from_raw(ptr: *mut T) -> Self {
        let ptr = NonNull::new(ptr).expect("PoolBox::from_raw called with null pointer");
        Self {
            ptr,
            _marker: PhantomData,
        }
    }
}

impl<T> Deref for PoolBox<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: `self` uniquely owns the initialized `T` at `self.ptr`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> DerefMut for PoolBox<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: `&mut self` grants exclusive access to the initialized `T`.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T> Drop for PoolBox<T> {
    fn drop(&mut self) {
        let raw = self.ptr.as_ptr();
        // SAFETY: `self` uniquely owns `raw`; drop `T` in place before freeing.
        unsafe { core::ptr::drop_in_place(raw) };
        if size_of::<T>() > 0 {
            drop(PoolBlock {
                ptr: self.ptr.cast(),
            });
        }
    }
}

/// Owned, fallibly allocated raw byte block in the executive pool under an
/// explicit 4-byte NT pool tag.
///
/// Unlike `Vec<u8>` or `Box<[u8]>`, `PoolBlock` carries a raw `NonNull<u8>`
/// pointer with no `noalias` slice reference, making it sound to pass
/// [`Self::as_mut_ptr`] across driver/IRP boundaries while retaining RAII
/// cleanup via [`check_free_result`] on drop.
///
/// # Invariants
/// `ptr` is a uniquely owned live allocation of at least `len` bytes from
/// [`alloc`] (or [`alloc_zeroed`]) that has not been freed.
#[must_use]
pub(crate) struct PoolBlock {
    ptr: NonNull<u8>,
}

impl PoolBlock {
    /// Fallibly allocate an uninitialized `len`-byte pool block under `tag`.
    pub(crate) fn try_alloc(len: usize, tag: u32) -> Result<Self, NtError> {
        if crate::rt::pool_refused() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        let ptr = NonNull::new(alloc(len.max(1), tag))
            .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        Ok(Self { ptr })
    }

    /// Fallibly allocate a zero-initialized `len`-byte pool block under `tag`.
    pub(crate) fn try_alloc_zeroed(len: usize, tag: u32) -> Result<Self, NtError> {
        if crate::rt::pool_refused() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        let ptr = NonNull::new(alloc_zeroed(len.max(1), tag))
            .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        Ok(Self { ptr })
    }

    /// Allocate a `len`-byte pool block matching `ExAllocatePoolWithTag`
    /// semantics (raising `STATUS_INSUFFICIENT_RESOURCES` when
    /// `RAISE_IF_ALLOCATION_FAILURE` is set in `pool_type`).
    pub(crate) fn try_alloc_with_tag(
        pool_type: u32,
        len: usize,
        tag: u32,
    ) -> Result<Self, NtError> {
        if crate::rt::pool_refused() {
            if pool_type & RAISE_IF_ALLOCATION_FAILURE != 0 {
                raise_no_memory();
            }
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        let ptr = NonNull::new(alloc_with_tag(pool_type, len, tag).cast::<u8>())
            .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        Ok(Self { ptr })
    }

    /// Fallibly allocate a zero-initialized, physically contiguous `len`-byte
    /// pool block whose frames lie within `within`, under `tag`.
    pub(crate) fn try_alloc_contiguous(
        len: usize,
        tag: u32,
        within: &Within,
    ) -> Result<Self, NtError> {
        if crate::rt::pool_refused() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        let ptr = NonNull::new(alloc_contiguous(len, tag, within))
            .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        Ok(Self { ptr })
    }

    /// Raw pointer to the owned byte block.
    #[inline]
    pub(crate) const fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    /// Raw mutable pointer to the owned byte block.
    #[inline]
    pub(crate) fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    /// Consume the owner without freeing, transferring ownership to the raw pointer.
    #[inline]
    pub(crate) fn into_raw(self) -> *mut u8 {
        let this = ManuallyDrop::new(self);
        this.ptr.as_ptr()
    }

    /// Adopt a nullable raw pool pointer into an RAII [`PoolBlock`], returning
    /// `None` if `ptr` is null.
    ///
    /// # Safety
    /// When non-null, `ptr` must be a uniquely owned live pool allocation
    /// (from [`PoolBlock::try_alloc*`] or [`alloc`] / [`alloc_zeroed`] /
    /// [`alloc_contiguous`]) not otherwise freed or aliased after adoption.
    #[inline]
    pub(crate) unsafe fn adopt(ptr: *mut u8) -> Option<Self> {
        NonNull::new(ptr).map(|ptr| Self { ptr })
    }

    /// Drop an adopted pool block, or bugcheck `0xC2 BAD_POOL_CALLER` if
    /// `block` is `None` (used on unconditional driver-export free paths such
    /// as `MmFreeContiguousMemory`, `IoFreeWorkItem`, and `SeFreePrivileges`
    /// where passing NULL must bugcheck as on Windows).
    #[inline]
    pub(crate) fn free_or_bugcheck(block: Option<Self>) {
        match block {
            Some(b) => drop(b),
            None => check_free_result(0, Err(PoolError::NotAllocated)),
        }
    }
}

impl Drop for PoolBlock {
    fn drop(&mut self) {
        let raw = self.ptr.as_ptr();
        // SAFETY: `self` uniquely owns the live pool allocation at `raw`.
        check_free_result(raw as usize, unsafe { free(raw) });
    }
}

#[repr(C)]
struct PoolArcInner<T> {
    value: T,
    // ATOMIC(lock): PoolArc strong reference count
    count: AtomicUsize,
}

/// Fallibly allocated, tagged, atomically reference-counted smart pointer
/// backed by [`PoolBox`].
///
/// # Invariants
/// `inner` points to a live [`PoolArcInner<T>`] allocated via [`PoolBox`] whose
/// strong `count >= 1` for the lifetime of this handle.
#[must_use]
pub(crate) struct PoolArc<T> {
    inner: NonNull<PoolArcInner<T>>,
    _marker: PhantomData<T>,
}

// SAFETY: `PoolArc<T>` shares `&T` across threads and drops `T` on whichever
// thread releases the final reference; both are sound whenever `T: Send + Sync`.
unsafe impl<T: Send + Sync> Send for PoolArc<T> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync> Sync for PoolArc<T> {}

impl<T> PoolArc<T> {
    /// Fallibly allocate `value` in a reference-counted pool block under `tag`.
    pub(crate) fn try_new(tag: u32, value: T) -> Result<Self, NtError> {
        let boxed = PoolBox::try_new(
            tag,
            PoolArcInner {
                count: AtomicUsize::new(1),
                value,
            },
        )?;
        Ok(Self {
            // SAFETY: `PoolBox::into_raw` on non-ZST `PoolArcInner<T>` is non-null.
            inner: unsafe { NonNull::new_unchecked(boxed.into_raw()) },
            _marker: PhantomData,
        })
    }

    /// True if `a` and `b` point to the same allocation.
    #[inline]
    pub(crate) fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.inner == b.inner
    }

    /// Consume one strong reference and return a raw pointer to `T`.
    #[inline]
    pub(crate) fn into_raw(this: Self) -> *const T {
        let this = ManuallyDrop::new(this);
        this.inner.as_ptr().cast::<T>()
    }

    /// Reclaim one strong reference previously converted via [`Self::into_raw`].
    ///
    /// # Safety
    /// `ptr` must have come from [`PoolArc::<T>::into_raw`] and the strong
    /// reference it represents must not have been reclaimed already.
    #[inline]
    pub(crate) unsafe fn from_raw(ptr: *const T) -> Self {
        let inner = NonNull::new(ptr.cast_mut().cast::<PoolArcInner<T>>())
            .expect("PoolArc::from_raw called with null pointer");
        Self {
            inner,
            _marker: PhantomData,
        }
    }
}

impl<T> Clone for PoolArc<T> {
    fn clone(&self) -> Self {
        // SAFETY: `self` holds a live strong count keeping `inner` valid.
        let prev = unsafe { self.inner.as_ref() }
            .count
            .fetch_add(1, Ordering::Relaxed);
        if prev > isize::MAX as usize {
            crate::debug::bugcheck(format_args!("PoolArc reference count overflow"));
        }
        Self {
            inner: self.inner,
            _marker: PhantomData,
        }
    }
}

impl<T> Deref for PoolArc<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: `self` holds a live strong count keeping `inner` valid.
        unsafe { &self.inner.as_ref().value }
    }
}

impl<T> Drop for PoolArc<T> {
    fn drop(&mut self) {
        // SAFETY: `self` owns one strong count keeping `self.inner` live.
        let prev = unsafe { self.inner.as_ref() }
            .count
            .fetch_sub(1, Ordering::Release);
        if prev == 1 {
            core::sync::atomic::fence(Ordering::Acquire);
            // SAFETY: strong count reached 0 after Acquire fence; reclaim `PoolBox`.
            drop(unsafe { PoolBox::from_raw(self.inner.as_ptr()) });
        }
    }
}

/// Fallible-growth vector backed by the kernel pool (`alloc::vec::Vec`).
///
/// Exposes only fallible allocation/growth operations so callers cannot
/// accidentally trigger an alloc-error abort on user-reachable paths.
#[derive(Debug)]
pub(crate) struct PoolVec<T>(alloc::vec::Vec<T>);

impl<T> PoolVec<T> {
    /// Empty vector (no allocation).
    pub(crate) const fn new() -> Self {
        Self(alloc::vec::Vec::new())
    }

    /// Fallibly pre-allocate room for `cap` elements.
    pub(crate) fn try_with_capacity(cap: usize) -> Result<Self, NtError> {
        Ok(Self(crate::rt::try_vec_with_capacity(cap)?))
    }

    /// Fallibly reserve capacity for at least `additional` more elements.
    pub(crate) fn try_reserve(&mut self, additional: usize) -> Result<(), NtError> {
        self.0
            .try_reserve(additional)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))
    }

    /// Fallibly append one element.
    pub(crate) fn try_push(&mut self, value: T) -> Result<(), NtError> {
        self.try_reserve(1)?;
        self.0.push(value);
        Ok(())
    }

    /// Fallibly append all elements of `src`.
    #[allow(dead_code)] // Called by selftests.
    pub(crate) fn try_extend_from_slice(&mut self, src: &[T]) -> Result<(), NtError>
    where
        T: Copy,
    {
        self.try_reserve(src.len())?;
        self.0.extend_from_slice(src);
        Ok(())
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(crate) fn swap_remove(&mut self, index: usize) -> T {
        self.0.swap_remove(index)
    }
}

impl<T> Default for PoolVec<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Deref for PoolVec<T> {
    type Target = [T];

    #[inline]
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T> DerefMut for PoolVec<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T> IntoIterator for PoolVec<T> {
    type Item = T;
    type IntoIter = alloc::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

#[cfg(feature = "selftest")]
/// The variants give what the plain routines give: blocks aligned by
/// size, a block for no bytes, null (and nothing worse) for more than
/// there is; and the free that names no tag gives it all back. Returns
/// the blocks allocated and freed.
pub(crate) fn variants_test() -> Result<u32, &'static str> {
    const TAG: u32 = u32::from_le_bytes(*b"NkPv");
    /// `HighPoolPriority`, `LowPoolPriority`, `NormalPoolPriority`.
    const PRIORITIES: [u32; 3] = [32, 0, 16];
    let before = usage();
    let mut blocks = 0;
    for (size, align) in [(64, 16), (PAGE_SIZE + 64, PAGE_SIZE), (0, 16)] {
        for priority in PRIORITIES {
            let block = super::exports::ExAllocatePoolWithTagPriority(1, size, TAG, priority);
            if block.is_null() {
                return Err("an allocation with a priority failed");
            }
            if block as usize % align != 0 {
                return Err("a block is not aligned as its size requires");
            }
            // SAFETY: fresh block of `size` bytes exclusively owned by this test.
            unsafe { block.cast::<u8>().write_bytes(0x5A, size) };
            // SAFETY: `block` was allocated above and is freed once.
            #[allow(deprecated)]
            unsafe {
                super::exports::ExFreePool(block);
            }
            blocks += 1;
        }
    }
    if !super::exports::ExAllocatePoolWithTagPriority(0, 1 << 46, TAG, 16).is_null() {
        return Err("more memory than there is was allocated");
    }
    if usage() != before {
        return Err("ExFreePool did not give the blocks back");
    }
    // Exercise `PoolBox`, `PoolArc`, and `PoolVec` including OOM injection.
    {
        let mut bx =
            PoolBox::try_new(TAG, 0x1234_5678u64).map_err(|_| "PoolBox::try_new failed")?;
        *bx ^= 0xFFFF;
        if *bx != (0x1234_5678u64 ^ 0xFFFF) {
            return Err("PoolBox deref_mut mismatch");
        }
        let raw = bx.into_raw();
        // SAFETY: `raw` just came from `PoolBox::into_raw`.
        let bx2 = unsafe { PoolBox::from_raw(raw) };
        if *bx2 != (0x1234_5678u64 ^ 0xFFFF) {
            return Err("PoolBox::from_raw mismatch");
        }
        let arc = PoolArc::try_new(TAG, 42u32).map_err(|_| "PoolArc::try_new failed")?;
        let arc2 = arc.clone();
        if !PoolArc::ptr_eq(&arc, &arc2) || *arc2 != 42 {
            return Err("PoolArc clone mismatch");
        }
        let mut pv = PoolVec::try_with_capacity(4).map_err(|_| "PoolVec::try_with_capacity")?;
        pv.try_extend_from_slice(&[1u32, 2, 3])
            .map_err(|_| "PoolVec::try_extend_from_slice")?;
        pv.try_push(4).map_err(|_| "PoolVec::try_push")?;
        if *pv != [1, 2, 3, 4] {
            return Err("PoolVec contents mismatch");
        }
        crate::rt::watch(1);
        let oom_box = PoolBox::try_new(TAG, 7u64);
        let _ = crate::rt::unwatch();
        if oom_box.is_ok() {
            return Err("PoolBox ignored OOM injection");
        }
        crate::rt::watch(1);
        let oom_arc = PoolArc::try_new(TAG, 7u64);
        let _ = crate::rt::unwatch();
        if oom_arc.is_ok() {
            return Err("PoolArc ignored OOM injection");
        }
    }
    if usage() != before {
        return Err("PoolBox/PoolArc/PoolVec leaked pool memory");
    }
    Ok(blocks)
}
