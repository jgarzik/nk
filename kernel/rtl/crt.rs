//! The C runtime's string functions, as the kernel exports them. The
//! comparisons and searches are `nk_rtl::crt`, which reads a string one
//! character at a time and no further than its answer needs: here each
//! character comes straight from the caller's memory.

#![allow(non_snake_case)]

pub(super) use core::sync::atomic::AtomicU32;

/// The character at each index of a NUL-terminated string.
///
/// # Safety
/// `string` is NUL-terminated, and the result is asked for nothing past
/// the terminator.
pub(super) unsafe fn at(string: *const u8) -> impl Fn(usize) -> u8 {
    // SAFETY: caller guarantees `string` is NUL-terminated and index never passes NUL.
    move |index| unsafe { string.wrapping_add(index).read() }
}

/// The seed of [`rand`]: one for the whole system, as the kernel's C
/// runtime has no thread to keep one for. Must remain lock-free because
/// Windows' `rand` has no IRQL limit (e.g. `storport.sys` runs at DIRQL) and
/// a racy LCG seed advance is harmless.
// ATOMIC(stat): kernel CRT super::exports::rand() PRNG seed (any-IRQL, racy advance is harmless)
pub(super) static SEED: AtomicU32 = AtomicU32::new(1);

/// Swap `width` bytes between non-overlapping pointers `a` and `b`.
///
/// # Safety
/// `a` and `b` are valid for `width` readable/writable bytes and do not overlap.
pub(super) unsafe fn swap_bytes(a: *mut u8, b: *mut u8, width: usize) {
    if a == b {
        return;
    }
    for i in 0..width {
        let pa = a.wrapping_add(i);
        let pb = b.wrapping_add(i);
        // SAFETY: caller guarantees `a` is readable for `width` bytes.
        let x = unsafe { pa.read() };
        // SAFETY: caller guarantees `b` is readable for `width` bytes.
        let y = unsafe { pb.read() };
        // SAFETY: caller guarantees `a` is writable for `width` bytes.
        unsafe { pa.write(y) };
        // SAFETY: caller guarantees `b` is writable for `width` bytes.
        unsafe { pb.write(x) };
    }
}
