//! Assembly byte-level memory leaves for foreign memory on arm64.
//!
//! These routines operate directly on raw pointers without forming Rust
//! references (`&[u8]` / `&mut [u8]`), avoiding compiler aliasing assumptions
//! over memory that a driver, firmware, or another CPU may mutate
//! concurrently (`doc/BOUNDARIES.md`, Rule 4).
//!
//! Each leaf preserves `PSTATE.PAN`, so hardware PAN remains armed in NK code
//! and `arch::seh::fault_copy` stays the sole user-access window.

use core::arch::global_asm;

global_asm!(
    r#"
.text

    .globl nk_bytes_copy
// x0: dst, x1: src, x2: len. Non-overlapping copy.
nk_bytes_copy:
    .seh_proc nk_bytes_copy
    .seh_endprologue
    cmp x2, #8
    b.lo 2f
1:
    ldr x9, [x1], #8
    str x9, [x0], #8
    sub x2, x2, #8
    cmp x2, #8
    b.hs 1b
2:
    cbz x2, 4f
3:
    ldrb w9, [x1], #1
    strb w9, [x0], #1
    subs x2, x2, #1
    b.ne 3b
4:
    ret
    .seh_endproc

    .globl nk_bytes_move
// x0: dst, x1: src, x2: len. Overlap-safe copy.
nk_bytes_move:
    .seh_proc nk_bytes_move
    .seh_endprologue
    cbz x2, 6f
    cmp x0, x1
    b.eq 6f
    b.lo 1f
    sub x9, x0, x1
    cmp x9, x2
    b.hs 1f
    add x0, x0, x2
    add x1, x1, x2
5:
    ldrb w9, [x1, #-1]!
    strb w9, [x0, #-1]!
    subs x2, x2, #1
    b.ne 5b
    ret
1:
    cmp x2, #8
    b.lo 3f
2:
    ldr x9, [x1], #8
    str x9, [x0], #8
    sub x2, x2, #8
    cmp x2, #8
    b.hs 2b
3:
    cbz x2, 6f
4:
    ldrb w9, [x1], #1
    strb w9, [x0], #1
    subs x2, x2, #1
    b.ne 4b
6:
    ret
    .seh_endproc

    .globl nk_bytes_fill
// x0: dst, w1: byte, x2: len. Fill `dst[..len]` with `byte`.
nk_bytes_fill:
    .seh_proc nk_bytes_fill
    .seh_endprologue
    and x9, x1, #0xff
    cmp x2, #8
    b.lo 2f
    orr x9, x9, x9, lsl #8
    orr x9, x9, x9, lsl #16
    orr x9, x9, x9, lsl #32
1:
    str x9, [x0], #8
    sub x2, x2, #8
    cmp x2, #8
    b.hs 1b
2:
    cbz x2, 4f
3:
    strb w9, [x0], #1
    subs x2, x2, #1
    b.ne 3b
4:
    ret
    .seh_endproc

    .globl nk_bytes_compare
// x0: a, x1: b, x2: len -> x0: leading matching bytes (0..=len).
nk_bytes_compare:
    .seh_proc nk_bytes_compare
    .seh_endprologue
    mov x9, #0
1:
    cmp x9, x2
    b.hs 2f
    ldrb w10, [x0, x9]
    ldrb w11, [x1, x9]
    cmp w10, w11
    b.ne 2f
    add x9, x9, #1
    b 1b
2:
    mov x0, x9
    ret
    .seh_endproc

    .globl nk_bytes_scan8
// x0: ptr, w1: byte, x2: max -> x0: first index matching `byte`, or `max`.
nk_bytes_scan8:
    .seh_proc nk_bytes_scan8
    .seh_endprologue
    and w1, w1, #0xff
    mov x9, #0
1:
    cmp x9, x2
    b.hs 2f
    ldrb w10, [x0, x9]
    cmp w10, w1
    b.eq 2f
    add x9, x9, #1
    b 1b
2:
    mov x0, x9
    ret
    .seh_endproc

    .globl nk_bytes_scan16
// x0: ptr, w1: unit, x2: max (in u16 units) -> x0: first index matching `unit`, or `max`.
nk_bytes_scan16:
    .seh_proc nk_bytes_scan16
    .seh_endprologue
    and w1, w1, #0xffff
    mov x9, #0
1:
    cmp x9, x2
    b.hs 2f
    ldrh w10, [x0, x9, lsl #1]
    cmp w10, w1
    b.eq 2f
    add x9, x9, #1
    b 1b
2:
    mov x0, x9
    ret
    .seh_endproc
"#
);

unsafe extern "C" {
    fn nk_bytes_copy(dst: *mut u8, src: *const u8, len: usize);
    fn nk_bytes_move(dst: *mut u8, src: *const u8, len: usize);
    fn nk_bytes_fill(dst: *mut u8, byte: u8, len: usize);
    fn nk_bytes_compare(a: *const u8, b: *const u8, len: usize) -> usize;
    fn nk_bytes_scan8(ptr: *const u8, byte: u8, max: usize) -> usize;
    fn nk_bytes_scan16(ptr: *const u16, unit: u16, max: usize) -> usize;
}

/// Copy `len` bytes from `src` to non-overlapping `dst`.
///
/// # Safety
/// When `len > 0`, `src` must be readable and `dst` must be writable for `len`
/// bytes, and the two ranges must not overlap.
#[inline]
pub(crate) unsafe fn copy(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: caller guarantees valid non-overlapping ranges for `len` bytes.
    unsafe { nk_bytes_copy(dst, src, len) };
}

/// Copy `len` bytes from `src` to `dst`, tolerating overlap.
///
/// # Safety
/// When `len > 0`, `src` must be readable and `dst` must be writable for `len`
/// bytes.
#[inline]
pub(crate) unsafe fn move_(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 || core::ptr::eq(dst.cast_const(), src) {
        return;
    }
    // SAFETY: caller guarantees valid ranges for `len` bytes.
    unsafe { nk_bytes_move(dst, src, len) };
}

/// Fill `len` bytes at `dst` with `byte`.
///
/// # Safety
/// When `len > 0`, `dst` must be writable for `len` bytes.
#[inline]
pub(crate) unsafe fn fill(dst: *mut u8, byte: u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: caller guarantees `dst` is writable for `len` bytes.
    unsafe { nk_bytes_fill(dst, byte, len) };
}

/// Count leading matching bytes (`0..=len`) between `a` and `b`.
///
/// # Safety
/// When `len > 0`, both `a` and `b` must be readable for `len` bytes.
#[inline]
pub(crate) unsafe fn compare(a: *const u8, b: *const u8, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    // SAFETY: caller guarantees `a` and `b` are readable for `len` bytes.
    unsafe { nk_bytes_compare(a, b, len) }
}

/// Return the index of the first occurrence of `byte` in `ptr[..max]`, or
/// `max` if not found. Stops reading immediately at the first match.
///
/// # Safety
/// Every byte before the first match (up to `max` bytes) must be readable.
#[inline]
pub(crate) unsafe fn scan8(ptr: *const u8, byte: u8, max: usize) -> usize {
    if max == 0 {
        return 0;
    }
    // SAFETY: caller guarantees readability up to the first match or `max`.
    unsafe { nk_bytes_scan8(ptr, byte, max) }
}

/// Return the index of the first occurrence of `unit` in `ptr[..max]` (in
/// `u16` code units, tolerating unaligned pointers), or `max` if not found.
/// Stops reading immediately at the first match.
///
/// # Safety
/// Every `u16` unit before the first match (up to `max` units) must be readable.
#[inline]
pub(crate) unsafe fn scan16(ptr: *const u16, unit: u16, max: usize) -> usize {
    if max == 0 {
        return 0;
    }
    // SAFETY: caller guarantees readability up to the first match or `max`.
    unsafe { nk_bytes_scan16(ptr, unit, max) }
}
