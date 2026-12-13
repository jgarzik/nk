//! Assembly byte-level memory leaves for foreign memory on x86-64.
//!
//! These routines operate directly on raw pointers without forming Rust
//! references (`&[u8]` / `&mut [u8]`), avoiding compiler aliasing assumptions
//! over memory that a Windows driver, firmware, or another CPU may mutate
//! concurrently (`doc/BOUNDARIES.md`, Rule 4).
//!
//! Each leaf preserves `RFLAGS.AC` (never executes `stac` or `clac`), so
//! hardware SMAP remains armed in NK code and `arch::seh::fault_copy` stays
//! the sole user-access window until export thunks adopt Stage 2 SMAP.

use core::arch::global_asm;

global_asm!(
    r#"
.text

    .globl nk_bytes_copy
// rcx: dst, rdx: src, r8: len. Non-overlapping copy.
nk_bytes_copy:
    .seh_proc nk_bytes_copy
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    .seh_endprologue
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    cld
    rep movsb
    pop rdi
    pop rsi
    ret
    .seh_endproc

    .globl nk_bytes_move
// rcx: dst, rdx: src, r8: len. Overlap-safe copy (never sets DF).
nk_bytes_move:
    .seh_proc nk_bytes_move
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    .seh_endprologue
    test r8, r8
    jz 3f
    cmp rcx, rdx
    je 3f
    jb 1f
    mov rax, rcx
    sub rax, rdx
    cmp rax, r8
    jae 1f
2:
    mov al, byte ptr [rdx + r8 - 1]
    mov byte ptr [rcx + r8 - 1], al
    dec r8
    jnz 2b
    jmp 3f
1:
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    cld
    rep movsb
3:
    pop rdi
    pop rsi
    ret
    .seh_endproc

    .globl nk_bytes_fill
// rcx: dst, dl: byte, r8: len. Fill `dst[..len]` with `byte`.
nk_bytes_fill:
    .seh_proc nk_bytes_fill
    push rdi
    .seh_pushreg rdi
    .seh_endprologue
    mov rdi, rcx
    mov eax, edx
    mov rcx, r8
    cld
    rep stosb
    pop rdi
    ret
    .seh_endproc

    .globl nk_bytes_compare
// rcx: a, rdx: b, r8: len -> rax: leading matching bytes (0..=len).
nk_bytes_compare:
    .seh_proc nk_bytes_compare
    .seh_endprologue
    xor eax, eax
1:
    cmp rax, r8
    jae 2f
    mov r9b, byte ptr [rcx + rax]
    cmp r9b, byte ptr [rdx + rax]
    jne 2f
    inc rax
    jmp 1b
2:
    ret
    .seh_endproc

    .globl nk_bytes_scan8
// rcx: ptr, dl: byte, r8: max -> rax: first index matching `byte`, or `max`.
nk_bytes_scan8:
    .seh_proc nk_bytes_scan8
    .seh_endprologue
    xor eax, eax
1:
    cmp rax, r8
    jae 2f
    cmp byte ptr [rcx + rax], dl
    je 2f
    inc rax
    jmp 1b
2:
    ret
    .seh_endproc

    .globl nk_bytes_scan16
// rcx: ptr, dx: unit, r8: max (in u16 units) -> rax: first index matching `unit`, or `max`.
nk_bytes_scan16:
    .seh_proc nk_bytes_scan16
    .seh_endprologue
    xor eax, eax
1:
    cmp rax, r8
    jae 2f
    cmp word ptr [rcx + rax * 2], dx
    je 2f
    inc rax
    jmp 1b
2:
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
