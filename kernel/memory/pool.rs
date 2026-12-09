//! The executive pool: the memory behind `ExAllocatePoolWithTag`.
//!
//! Small requests come from 1 MiB arenas managed by `nk_memory::heap`, as
//! many as the pool needs, tried next fit; a request of a page or more
//! gets its own page-aligned run of frames, as drivers expect of
//! Windows, noted in a table (`nk_memory::pooltab`) that grows with them.
//! Both live in the direct map, so pool memory is non-paged and
//! physically contiguous. The pool's own records are in frames of their
//! own, never in the pool.
//!
//! Every allocation is tracked: `usage()` is what the driver-unload leak
//! check compares, and a bad or overrunning free is reported, not obeyed.

use super::{PAGE_SIZE, alloc_frames, direct_to_phys, free_frames, phys_to_virt};
use crate::kcore::{Rank, SpinLock};
use core::marker::PhantomData;
use core::mem::ManuallyDrop;
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_memory::frames::Within;
#[cfg(feature = "selftest")]
use nk_memory::heap::Usage;
use nk_memory::heap::{Arena, HeapError};
use nk_memory::pooltab::{self, Entry};
use nk_ntabi::status::{NTSTATUS, STATUS_INSUFFICIENT_RESOURCES};

const ARENA_PAGES: usize = 256;
/// Requests at least this big bypass the arenas.
const LARGE_MIN: usize = PAGE_SIZE - 64;
/// The large-block table's first size, in slots (a power of two).
const FIRST_SLOTS: usize = 512;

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
            unsafe { free_frames(direct_to_phys(self.ptr.cast()), Self::pages(self.cap)) };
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

struct Pool {
    /// Each arena with the address its offsets are relative to, in order
    /// of address.
    arenas: FrameVec<(usize, Arena)>,
    /// The arena that last had room: the next request starts there.
    hint: usize,
    /// The large blocks: all `cap` slots in use as the table, `len`
    /// counting the entries.
    large: FrameVec<Entry>,
}

static POOL: SpinLock<Pool> = SpinLock::new(
    Rank::Pool,
    Pool {
        arenas: FrameVec::new(),
        hint: 0,
        large: FrameVec::new(),
    },
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolError {
    /// The pointer was not returned by `alloc`, or was already freed.
    NotAllocated,
    /// The allocation was written past its end.
    Overrun { tag: u32, size: usize },
}

impl Pool {
    /// The large-block table's slots, all of them.
    fn slots(&mut self) -> &mut [Entry] {
        if self.large.ptr.is_null() {
            return &mut [];
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "NK-owned large-block hash table backing under POOL lock"
        )]
        // SAFETY: the table's `cap` slots are initialised (zeroed frames
        // are empty entries), under the pool's lock.
        unsafe {
            core::slice::from_raw_parts_mut(self.large.ptr, self.large.cap)
        }
    }

    /// Room for one more large block: the table doubled, its entries
    /// moved, when it would be more than three quarters full.
    fn room_for_large(&mut self) -> bool {
        let (cap, used) = (self.large.cap, self.large.len);
        if cap != 0 && !pooltab::full(cap, used) {
            return true;
        }
        let want = if cap == 0 { FIRST_SLOTS } else { cap * 2 };
        let mut bigger = FrameVec::<Entry>::new();
        if !bigger.reserve(want) {
            return false;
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
        if !old.ptr.is_null() {
            // SAFETY: physical frames are unmapped and no longer referenced.
            unsafe {
                free_frames(
                    direct_to_phys(old.ptr.cast()),
                    FrameVec::<Entry>::pages(old.cap),
                )
            };
        }
        true
    }

    /// Add an arena of fresh frames, keeping the arenas in order of
    /// address. Its index, or none without frames.
    fn add_arena(&mut self) -> Option<usize> {
        let len = self.arenas.len;
        if !self.arenas.reserve(len + 1) {
            return None;
        }
        let pa = alloc_frames(ARENA_PAGES)?;
        let base = phys_to_virt(pa);
        // SAFETY: these frames were just allocated for this arena and are
        // never freed; `Arena` accesses only headers and guard bytes via raw
        // pointers, never aliasing live allocations handed out by `alloc`.
        let arena = unsafe { Arena::from_raw_parts(base, ARENA_PAGES * PAGE_SIZE) };
        let at = self
            .arenas
            .as_slice()
            .partition_point(|(b, _)| *b < base as usize);
        let p = self.arenas.ptr;
        let src = p.wrapping_add(at);
        let dst = p.wrapping_add(at + 1);
        // SAFETY: room was reserved for `len + 1` elements; shift tail right by one.
        unsafe { core::ptr::copy(src, dst, len - at) };
        // SAFETY: `src` is now an uninitialized slot ready for the new arena entry.
        unsafe { src.write((base as usize, arena)) };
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

fn alloc_large(pool: &mut Pool, size: usize, tag: u32, within: Option<&Within>) -> *mut u8 {
    if !pool.room_for_large() {
        return core::ptr::null_mut();
    }
    let pages = size.div_ceil(PAGE_SIZE);
    let frames = match within {
        Some(within) => super::alloc_frames_within(pages, within),
        None => alloc_frames(pages),
    };
    let Some(pa) = frames else {
        return core::ptr::null_mut();
    };
    let addr = phys_to_virt(pa);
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
    addr
}

/// Allocate `size` bytes labelled `tag`. Null if memory is exhausted.
/// The contents are unspecified, as with the Windows routine.
pub(crate) fn alloc(size: usize, tag: u32) -> *mut u8 {
    let mut pool = POOL.lock();
    if size >= LARGE_MIN {
        return alloc_large(&mut pool, size, tag, None);
    }
    // Next fit over the arenas, from the one that last had room.
    let count = pool.arenas.len;
    let first = pool.hint;
    for step in 0..count {
        let at = (first + step) % count;
        let (_, arena) = &mut pool.arenas.as_mut_slice()[at];
        if let Some(off) = arena.alloc(size, tag) {
            // SAFETY: `off` lies inside the arena's `[base, base + len)` allocation.
            let block = unsafe { arena.base().add(off) };
            pool.hint = at;
            return block;
        }
    }
    let Some(at) = pool.add_arena() else {
        return core::ptr::null_mut();
    };
    pool.hint = at;
    let (_, arena) = &mut pool.arenas.as_mut_slice()[at];
    arena.alloc(size, tag).map_or(core::ptr::null_mut(), |off| {
        // SAFETY: `off` lies inside the arena's `[base, base + len)` allocation.
        unsafe { arena.base().add(off) }
    })
}

/// Allocate `size` bytes labelled `tag` as whole, zeroed pages whose
/// frames are one run where `within` allows. Null if there is no such
/// run free. The block is freed like any other.
fn alloc_contiguous(size: usize, tag: u32, within: &Within) -> *mut u8 {
    alloc_large(&mut POOL.lock(), size.max(1), tag, Some(within))
}

/// Free an allocation. Returns its size and tag.
///
/// # Safety
/// `ptr` must be a live allocation from [`alloc`], [`alloc_zeroed`], or
/// [`alloc_contiguous`] that has not already been freed and has no remaining
/// live references or pointers dereferencing it.
pub(crate) unsafe fn free(ptr: *mut u8) -> Result<(usize, u32), PoolError> {
    let addr = ptr as usize;
    let mut pool = POOL.lock();
    if let Some(l) = pooltab::remove(pool.slots(), addr) {
        pool.large.len -= 1;
        // SAFETY: `l.pages` frames were allocated exclusively for `ptr`.
        unsafe { free_frames(direct_to_phys(ptr), l.pages) };
        return Ok((l.size, l.tag));
    }
    let (base, arena) = pool.arena_of(addr).ok_or(PoolError::NotAllocated)?;
    arena.free(addr - *base).map_err(|e| match e {
        HeapError::Overrun { tag, size } => PoolError::Overrun { tag, size },
        HeapError::NotAllocated | HeapError::Corrupt => PoolError::NotAllocated,
    })
}

/// Size and tag of the live allocation at `ptr`, if it is one.
pub(crate) fn info(ptr: *const u8) -> Option<(usize, u32)> {
    let addr = ptr as usize;
    let mut pool = POOL.lock();
    if let Some(at) = pooltab::find(pool.slots(), addr) {
        let l = pool.slots()[at];
        return Some((l.size, l.tag));
    }
    let (base, arena) = pool.arena_of(addr)?;
    arena.info(addr - *base).ok()
}

/// [`ExQueryPoolBlockSize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/):
/// return the allocated byte size of `pool_block` and clear `*quota_charged`.
///
/// # Safety
/// `pool_block` is a live pool allocation; `quota_charged` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ExQueryPoolBlockSize(
    pool_block: *const core::ffi::c_void,
    quota_charged: *mut u8,
) -> usize {
    if !quota_charged.is_null() {
        // SAFETY: per the contract.
        unsafe { quota_charged.write(0) };
    }
    if pool_block.is_null() {
        return 0;
    }
    info(pool_block.cast()).map_or(0, |(size, _)| size)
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
    let mut pool = POOL.lock();
    let mut total = Usage::default();
    for (_, arena) in pool.arenas.as_slice() {
        total.blocks += arena.usage().blocks;
        total.bytes += arena.usage().bytes;
    }
    for l in pool.slots().iter().filter(|l| l.addr != 0) {
        total.blocks += 1;
        total.bytes += l.size;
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
                blocks: total.blocks - worker_blocks,
                bytes: total.bytes - worker_bytes,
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
    let mut pool = POOL.lock();
    let arenas = pool.arenas.len * ARENA_PAGES + pool.arenas.frames();
    let large: usize = pool
        .slots()
        .iter()
        .filter(|l| l.addr != 0)
        .map(|l| l.pages)
        .sum();
    (arenas + large + pool.large.frames()) as u64
}

#[cfg(feature = "selftest")]
/// Walk every arena checking headers and guard bytes.
pub(crate) fn check() -> Result<(), HeapError> {
    POOL.lock()
        .arenas
        .as_slice()
        .iter()
        .try_for_each(|(_, arena)| arena.walk(|_, _| {}))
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
        if info(block) != Some((PAGE_SIZE, TAG ^ i)) {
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
const QUOTA_FAIL_INSTEAD_OF_RAISE: u32 = 8;
/// `POOL_RAISE_IF_ALLOCATION_FAILURE`, or'ed into the pool type.
const RAISE_IF_ALLOCATION_FAILURE: u32 = 16;

/// Raise `STATUS_INSUFFICIENT_RESOURCES` in the routine that calls
/// this, as `ExRaiseStatus` would there. The caller holds nothing an
/// unwind would have to give back.
fn raise_no_memory() -> ! {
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
    let block = alloc(number_of_bytes.max(1), tag);
    if block.is_null() && pool_type & RAISE_IF_ALLOCATION_FAILURE != 0 {
        raise_no_memory();
    }
    block.cast()
}

/// [`ExAllocatePoolWithTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddm/nf-wdm-exallocatepoolwithtag).
/// Every pool type gets non-paged memory, which is always a legal answer.
/// When memory is exhausted: null, or with
/// `POOL_RAISE_IF_ALLOCATION_FAILURE` in the pool type the exception
/// `STATUS_INSUFFICIENT_RESOURCES`. The contents are unspecified.
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must call `memory::pool::alloc` or `PoolBox`")]
pub(crate) extern "C" fn ExAllocatePoolWithTag(
    pool_type: u32,
    number_of_bytes: usize,
    tag: u32,
) -> *mut core::ffi::c_void {
    alloc_with_tag(pool_type, number_of_bytes, tag)
}

/// [`ExAllocatePool2`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool2):
/// a block of `number_of_bytes`, zeroed unless `POOL_FLAG_UNINITIALIZED`
/// is given. Each of the three pool types is given non-paged memory, as
/// `ExAllocatePoolWithTag` gives it. When memory is exhausted: null, or
/// with `POOL_FLAG_RAISE_ON_FAILURE` the exception
/// `STATUS_INSUFFICIENT_RESOURCES`.
///
/// Partial: quota charging, session pool and cache alignment, which no
/// binary NK runs asks for, stop the system by name.
#[allow(non_snake_case)]
pub(crate) extern "C" fn ExAllocatePool2(
    flags: u64,
    number_of_bytes: usize,
    tag: u32,
) -> *mut core::ffi::c_void {
    const USE_QUOTA: u64 = 0x1;
    const UNINITIALIZED: u64 = 0x2;
    const SESSION: u64 = 0x4;
    const CACHE_ALIGNED: u64 = 0x8;
    const RAISE_ON_FAILURE: u64 = 0x20;
    const NON_PAGED: u64 = 0x40;
    const NON_PAGED_EXECUTE: u64 = 0x80;
    const PAGED: u64 = 0x100;
    let unsupported = flags & (USE_QUOTA | SESSION | CACHE_ALIGNED);
    let types = flags & (NON_PAGED | NON_PAGED_EXECUTE | PAGED);
    if unsupported != 0 || types.count_ones() != 1 {
        crate::debug::bugcheck(format_args!(
            "ExAllocatePool2: NK does not implement the pool flags {flags:#x}"
        ));
    }
    let block = alloc(number_of_bytes.max(1), tag);
    if block.is_null() {
        if flags & RAISE_ON_FAILURE != 0 {
            raise_no_memory();
        }
        return core::ptr::null_mut();
    }
    if flags & UNINITIALIZED == 0 {
        // SAFETY: a fresh block of at least that many bytes.
        unsafe { block.write_bytes(0, number_of_bytes) };
    }
    block.cast()
}

/// [`ExAllocatePool`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool):
/// `ExAllocatePoolWithTag` under the tag Windows gives a caller that
/// names none, `None`.
#[allow(non_snake_case)]
pub(crate) extern "C" fn ExAllocatePool(
    pool_type: u32,
    number_of_bytes: usize,
) -> *mut core::ffi::c_void {
    alloc_with_tag(pool_type, number_of_bytes, u32::from_le_bytes(*b"None"))
}

/// [`ExAllocatePoolWithQuotaTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithquotatag).
/// NK charges no quotas: there is one process. When memory is exhausted
/// it raises `STATUS_INSUFFICIENT_RESOURCES`, unless the caller asked
/// for null instead (`POOL_QUOTA_FAIL_INSTEAD_OF_RAISE`).
#[allow(non_snake_case)]
pub(crate) extern "C" fn ExAllocatePoolWithQuotaTag(
    pool_type: u32,
    number_of_bytes: usize,
    tag: u32,
) -> *mut core::ffi::c_void {
    let block = alloc(number_of_bytes.max(1), tag);
    if block.is_null() && pool_type & QUOTA_FAIL_INSTEAD_OF_RAISE == 0 {
        raise_no_memory();
    }
    block.cast()
}

/// Handle a [`free`] error by bugchecking with the Windows pool stop code.
#[inline]
fn check_free_result(addr: usize, res: Result<(usize, u32), PoolError>) {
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
    fn alloc_raw(tag: u32) -> Result<NonNull<T>, NTSTATUS> {
        const { assert!(align_of::<T>() <= PAGE_SIZE) };
        if size_of::<T>() == 0 {
            return Ok(NonNull::dangling());
        }
        if crate::rt::pool_refused() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let size = if align_of::<T>() > 16 {
            size_of::<T>().max(PAGE_SIZE)
        } else {
            size_of::<T>()
        };
        NonNull::new(alloc(size, tag).cast::<T>()).ok_or(STATUS_INSUFFICIENT_RESOURCES)
    }

    /// Fallibly allocate `value` in the executive pool under `tag`.
    pub(crate) fn try_new(tag: u32, value: T) -> Result<Self, NTSTATUS> {
        let ptr = Self::alloc_raw(tag)?;
        // SAFETY: `ptr` is a fresh aligned slot for `T` (or dangling for ZST).
        unsafe { ptr.as_ptr().write(value) };
        Ok(Self {
            ptr,
            _marker: PhantomData,
        })
    }

    /// Fallibly allocate a zero-initialized `T` in the executive pool under `tag`.
    #[allow(dead_code)]
    pub(crate) fn try_new_zeroed(tag: u32) -> Result<Self, NTSTATUS>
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
    #[allow(dead_code)]
    pub(crate) const fn as_ptr(&self) -> *const T {
        self.ptr.as_ptr()
    }

    /// Raw mutable pointer to the owned allocation.
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn as_mut_ptr(&mut self) -> *mut T {
        self.ptr.as_ptr()
    }

    /// Consume the owner without freeing, transferring ownership to the raw pointer.
    #[inline]
    #[allow(dead_code)]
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
    #[allow(dead_code)]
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
                len: size_of::<T>(),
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
    len: usize,
}

impl PoolBlock {
    /// Fallibly allocate an uninitialized `len`-byte pool block under `tag`.
    pub(crate) fn try_alloc(len: usize, tag: u32) -> Result<Self, NTSTATUS> {
        if crate::rt::pool_refused() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let ptr = NonNull::new(alloc(len.max(1), tag)).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(Self { ptr, len })
    }

    /// Fallibly allocate a zero-initialized `len`-byte pool block under `tag`.
    pub(crate) fn try_alloc_zeroed(len: usize, tag: u32) -> Result<Self, NTSTATUS> {
        if crate::rt::pool_refused() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let ptr =
            NonNull::new(alloc_zeroed(len.max(1), tag)).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(Self { ptr, len })
    }

    /// Allocate a `len`-byte pool block matching `ExAllocatePoolWithTag`
    /// semantics (raising `STATUS_INSUFFICIENT_RESOURCES` when
    /// `RAISE_IF_ALLOCATION_FAILURE` is set in `pool_type`).
    pub(crate) fn try_alloc_with_tag(
        pool_type: u32,
        len: usize,
        tag: u32,
    ) -> Result<Self, NTSTATUS> {
        if crate::rt::pool_refused() {
            if pool_type & RAISE_IF_ALLOCATION_FAILURE != 0 {
                raise_no_memory();
            }
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let ptr = NonNull::new(alloc_with_tag(pool_type, len, tag).cast::<u8>())
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(Self { ptr, len })
    }

    /// Fallibly allocate a zero-initialized, physically contiguous `len`-byte
    /// pool block whose frames lie within `within`, under `tag`.
    pub(crate) fn try_alloc_contiguous(
        len: usize,
        tag: u32,
        within: &Within,
    ) -> Result<Self, NTSTATUS> {
        if crate::rt::pool_refused() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let ptr = NonNull::new(alloc_contiguous(len, tag, within))
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(Self { ptr, len })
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

    /// Requested byte length of the block.
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn len(&self) -> usize {
        self.len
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
        NonNull::new(ptr).map(|ptr| Self { ptr, len: 0 })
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
    #[allow(dead_code)]
    pub(crate) fn try_new(tag: u32, value: T) -> Result<Self, NTSTATUS> {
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
    #[allow(dead_code)]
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
#[allow(dead_code)]
pub(crate) struct PoolVec<T>(alloc::vec::Vec<T>);

#[allow(dead_code)]
impl<T> PoolVec<T> {
    /// Empty vector (no allocation).
    pub(crate) const fn new() -> Self {
        Self(alloc::vec::Vec::new())
    }

    /// Fallibly pre-allocate room for `cap` elements.
    pub(crate) fn try_with_capacity(cap: usize) -> Result<Self, NTSTATUS> {
        Ok(Self(crate::rt::try_vec_with_capacity(cap)?))
    }

    /// Fallibly clone `src` into a new `PoolVec<T>`.
    pub(crate) fn try_from_slice(src: &[T]) -> Result<Self, NTSTATUS>
    where
        T: Clone,
    {
        Ok(Self(crate::rt::try_clone_slice(src)?))
    }

    /// Fallibly reserve capacity for at least `additional` more elements.
    pub(crate) fn try_reserve(&mut self, additional: usize) -> Result<(), NTSTATUS> {
        self.0
            .try_reserve(additional)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)
    }

    /// Fallibly append one element.
    pub(crate) fn try_push(&mut self, value: T) -> Result<(), NTSTATUS> {
        self.try_reserve(1)?;
        self.0.push(value);
        Ok(())
    }

    /// Fallibly append all elements of `src`.
    pub(crate) fn try_extend_from_slice(&mut self, src: &[T]) -> Result<(), NTSTATUS>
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

    pub(crate) fn pop(&mut self) -> Option<T> {
        self.0.pop()
    }

    pub(crate) fn remove(&mut self, index: usize) -> T {
        self.0.remove(index)
    }

    pub(crate) fn swap_remove(&mut self, index: usize) -> T {
        self.0.swap_remove(index)
    }

    pub(crate) fn retain<F: FnMut(&T) -> bool>(&mut self, f: F) {
        self.0.retain(f);
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }

    pub(crate) fn into_vec(self) -> alloc::vec::Vec<T> {
        self.0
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

/// [`ExFreePoolWithTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreepoolwithtag).
/// Freeing what was not allocated, or a block written past its end, stops
/// the system, as on Windows.
///
/// # Safety
/// `p` came from a pool allocation routine and is not used afterwards.
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must use `PoolBox` or `PoolBlock`")]
pub(crate) unsafe extern "C" fn ExFreePoolWithTag(p: *mut core::ffi::c_void, _tag: u32) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    check_free_result(p.addr(), unsafe { free(p.cast()) });
}

/// [`ExFreePool`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exfreepool):
/// `ExFreePoolWithTag` for a caller that names no tag.
///
/// # Safety
/// As `ExFreePoolWithTag`.
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must use `PoolBox` or `PoolBlock`")]
pub(crate) unsafe extern "C" fn ExFreePool(p: *mut core::ffi::c_void) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    check_free_result(p.addr(), unsafe { free(p.cast()) });
}

/// [`ExAllocatePoolWithTagPriority`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithtagpriority).
/// The priority says how readily Windows may refuse when memory runs
/// low. NK refuses only when it has none, which every priority allows.
#[allow(non_snake_case)]
pub(crate) extern "C" fn ExAllocatePoolWithTagPriority(
    pool_type: u32,
    number_of_bytes: usize,
    tag: u32,
    _priority: u32,
) -> *mut core::ffi::c_void {
    alloc_with_tag(pool_type, number_of_bytes, tag)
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
            let block = ExAllocatePoolWithTagPriority(1, size, TAG, priority);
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
                ExFreePool(block);
            }
            blocks += 1;
        }
    }
    if !ExAllocatePoolWithTagPriority(0, 1 << 46, TAG, 16).is_null() {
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
