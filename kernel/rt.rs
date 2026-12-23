//! Rust runtime glue: `alloc` collections draw from the kernel pool.
//!
//! Kernel-internal allocations therefore show up in pool accounting next
//! to driver allocations, under the tag `NkRs`. That is deliberate: the
//! driver-unload leak check then covers the kernel's own bookkeeping too.
//!
//! A test may watch one thread's allocations ([`watch`]): they are
//! counted, and one of them, chosen by its number, is refused as if
//! memory had run out. That is how the tests reach the paths taken when
//! the pool gives nothing, which a pool with memory never takes.

use crate::memory::pool;
use core::alloc::{GlobalAlloc, Layout};
#[cfg(feature = "selftest")]
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

const TAG: u32 = u32::from_le_bytes(*b"NkRs");

/// The thread whose allocations are watched, or null; how many it has
/// asked for since the watch began; and the number of the one to
/// refuse, 0 for none.
#[cfg(feature = "selftest")]
static WATCHED: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
#[cfg(feature = "selftest")]
static MADE: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "selftest")]
static REFUSED: AtomicU32 = AtomicU32::new(0);

/// Watch the calling thread's allocations from the kernel's own heap
/// until [`unwatch`]: count them, and refuse the one numbered `refuse`,
/// counting from 1 (0 refuses none). What a DPC routine allocates on
/// top of the thread counts as the thread's. One watch at a time: the
/// tests run one after another.
#[cfg(feature = "selftest")]
pub(crate) fn watch(refuse: u32) {
    MADE.store(0, Ordering::Relaxed);
    REFUSED.store(refuse, Ordering::Relaxed);
    WATCHED.store(crate::kcore::pcr::current_thread(), Ordering::Release);
}

/// End the watch. Returns the allocations the thread asked for
/// meanwhile, the refused one included.
#[cfg(feature = "selftest")]
pub(crate) fn unwatch() -> u32 {
    WATCHED.store(core::ptr::null_mut(), Ordering::Release);
    MADE.load(Ordering::Relaxed)
}

/// Whether this allocation is the one a watch says to refuse.
#[cfg(feature = "selftest")]
fn refused() -> bool {
    let watched = WATCHED.load(Ordering::Acquire);
    if watched.is_null() || watched != crate::kcore::pcr::current_thread() {
        return false;
    }
    MADE.fetch_add(1, Ordering::Relaxed) + 1 == REFUSED.load(Ordering::Relaxed)
}

#[cfg(not(feature = "selftest"))]
#[inline]
fn refused() -> bool {
    false
}

/// Whether a tagged pool allocation (`PoolBox` / `PoolArc`) should be refused
/// by the active [`watch`] OOM injector.
#[inline]
pub(crate) fn pool_refused() -> bool {
    refused()
}

struct PoolAllocator;

// SAFETY: `pool::alloc` returns exclusive memory of at least the requested
// size, 16-byte aligned for small blocks and page aligned for large ones;
// the size is raised below when the layout needs more alignment than a
// small block gives.
unsafe impl GlobalAlloc for PoolAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() > crate::memory::PAGE_SIZE || refused() {
            return core::ptr::null_mut();
        }
        // Anything stricter than 16 bytes takes the page-aligned path.
        let size = if layout.align() > 16 {
            layout.size().max(crate::memory::PAGE_SIZE)
        } else {
            layout.size()
        };
        pool::alloc(size, TAG)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        if let Err(e) = unsafe { pool::free(ptr) } {
            panic!("kernel heap free failed: {e:?} ptr={ptr:p} layout={layout:?}");
        }
    }
}

#[global_allocator]
static ALLOCATOR: PoolAllocator = PoolAllocator;

/// Lossless `u64 -> usize` conversion on NK's 64-bit targets (`x86_64` and `aarch64`),
/// compile-time checked via `assert!(usize::BITS == 64)`.
#[inline]
pub(crate) const fn usize_from_u64(v: u64) -> usize {
    const { assert!(usize::BITS == 64) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NK targets 64-bit platforms exclusively (compile-time asserted)"
    )]
    {
        v as usize
    }
}

/// Fallibly allocate an empty `Vec<T>` with capacity for `cap` elements,
/// returning `STATUS_INSUFFICIENT_RESOURCES` on pool exhaustion.
pub(crate) fn try_vec_with_capacity<T>(
    cap: usize,
) -> Result<alloc::vec::Vec<T>, nk_ntabi::status::NtError> {
    let mut v = alloc::vec::Vec::new();
    v.try_reserve_exact(cap)
        .map_err(|_| nk_ntabi::nt_err!(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES))?;
    Ok(v)
}

/// Fallibly allocate a zeroed `Vec<u8>` of `len` bytes, returning
/// `STATUS_INSUFFICIENT_RESOURCES` on pool exhaustion.
pub(crate) fn try_zeroed_bytes(
    len: usize,
) -> Result<alloc::vec::Vec<u8>, nk_ntabi::status::NtError> {
    let mut v = try_vec_with_capacity::<u8>(len)?;
    v.resize(len, 0);
    Ok(v)
}

/// Fallibly push `value` onto `vec`, returning `STATUS_INSUFFICIENT_RESOURCES`
/// instead of aborting on pool exhaustion.
pub(crate) fn try_push<T>(
    vec: &mut alloc::vec::Vec<T>,
    value: T,
) -> Result<(), nk_ntabi::status::NtError> {
    vec.try_reserve(1)
        .map_err(|_| nk_ntabi::nt_err!(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES))?;
    vec.push(value);
    Ok(())
}

/// Fallibly allocate `value` on the kernel heap (`Box<T>`), returning
/// `STATUS_INSUFFICIENT_RESOURCES` on pool exhaustion instead of calling the
/// Rust allocation error handler.
pub(crate) fn try_box<T>(value: T) -> Result<alloc::boxed::Box<T>, nk_ntabi::status::NtError> {
    let layout = Layout::new::<T>();
    if layout.size() == 0 {
        let ptr = core::ptr::NonNull::<T>::dangling().as_ptr();
        // SAFETY: `T` is a ZST; writing a zero-sized value to a non-null aligned pointer is valid.
        unsafe { ptr.write(value) };
        // SAFETY: `T` is a ZST; `ptr` is aligned and dangling, matching `Box::from_raw`'s contract.
        return Ok(unsafe { alloc::boxed::Box::from_raw(ptr) });
    }
    // SAFETY: `layout.size() > 0` checked above.
    let raw = unsafe { alloc::alloc::alloc(layout) }.cast::<T>();
    if raw.is_null() {
        return Err(nk_ntabi::nt_err!(
            nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES
        ));
    }
    // SAFETY: `raw` is a fresh, properly aligned allocation of `Layout::new::<T>()`.
    unsafe { raw.write(value) };
    // SAFETY: `raw` was initialized above and allocated via the global allocator.
    Ok(unsafe { alloc::boxed::Box::from_raw(raw) })
}

/// Fallibly append `src` onto `vec`, returning `STATUS_INSUFFICIENT_RESOURCES`
/// instead of aborting on pool exhaustion.
#[allow(dead_code)]
pub(crate) fn try_extend_from_slice<T: Copy>(
    vec: &mut alloc::vec::Vec<T>,
    src: &[T],
) -> Result<(), nk_ntabi::status::NtError> {
    vec.try_reserve(src.len())
        .map_err(|_| nk_ntabi::nt_err!(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES))?;
    vec.extend_from_slice(src);
    Ok(())
}

/// Fallibly clone `src` into an owned `Vec<T>`, returning
/// `STATUS_INSUFFICIENT_RESOURCES` on pool exhaustion.
pub(crate) fn try_clone_slice<T: Clone>(
    src: &[T],
) -> Result<alloc::vec::Vec<T>, nk_ntabi::status::NtError> {
    let mut v = try_vec_with_capacity::<T>(src.len())?;
    v.extend_from_slice(src);
    Ok(v)
}

/// Fallibly decode UTF-16 `units` into a `String` (replacing unpaired
/// surrogates with U+FFFD), returning `STATUS_INSUFFICIENT_RESOURCES` on pool
/// exhaustion instead of aborting.
pub(crate) fn try_utf16_lossy(
    units: &[u16],
) -> Result<alloc::string::String, nk_ntabi::status::NtError> {
    let mut out = alloc::string::String::new();
    out.try_reserve(units.len())
        .map_err(|_| nk_ntabi::nt_err!(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES))?;
    let mut buf = [0u8; 4];
    for ch in core::char::decode_utf16(units.iter().copied()) {
        let s = ch
            .unwrap_or(core::char::REPLACEMENT_CHARACTER)
            .encode_utf8(&mut buf);
        out.try_reserve(s.len())
            .map_err(|_| nk_ntabi::nt_err!(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES))?;
        out.push_str(s);
    }
    Ok(out)
}
