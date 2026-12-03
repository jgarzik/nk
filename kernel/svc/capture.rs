//! Uniform argument capture and write-back for NT system services.
//!
//! Rules:
//! - When `PreviousMode == UserMode`, every caller pointer is probed against
//!   `MmUserProbeAddress` (`nk_mm::probe`) and copied through `mm::user::copy`
//!   (fault-protected). A fault returns `STATUS_ACCESS_VIOLATION`; misalignment
//!   returns `STATUS_DATATYPE_MISALIGNMENT`.
//! - When `PreviousMode == KernelMode`, caller pointers are trusted directly,
//!   matching Windows' `PreviousMode` contract.
//! - NK never creates a Rust reference (`&T` / `&mut T`) into user memory and
//!   never touches user memory while holding a spin lock.

use crate::ke::thread;
use crate::mm::user::{self, USER_PROBE_ADDRESS};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{MaybeUninit, align_of, offset_of, size_of};
use nk_mm::probe::{self, ProbeError};
use nk_ntabi::io::{IO_STATUS_BLOCK, KERNEL_MODE, UNICODE_STRING};
use nk_ntabi::ob::{OBJ_KERNEL_HANDLE, OBJ_VALID_ATTRIBUTES, OBJECT_ATTRIBUTES};
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::*;
use nk_ob::handles::Mode;

/// Maximum captured byte buffer size for single-shot capture helpers (64 MiB).
const MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;

/// Current thread's `PreviousMode` (`KERNEL_MODE` or `USER_MODE`).
#[inline]
pub fn mode() -> i8 {
    thread::previous_mode()
}

/// Whether `mode` represents a user-mode caller.
#[inline]
pub fn is_user(mode: i8) -> bool {
    mode != KERNEL_MODE
}

/// Convert `KPROCESSOR_MODE` into `nk_ob::handles::Mode`.
#[inline]
pub fn handle_mode(mode: i8) -> Mode {
    if is_user(mode) {
        Mode::User
    } else {
        Mode::Kernel
    }
}

fn map_probe(err: ProbeError) -> NTSTATUS {
    match err {
        ProbeError::AccessViolation => STATUS_ACCESS_VIOLATION,
        ProbeError::DatatypeMisalignment => STATUS_DATATYPE_MISALIGNMENT,
        ProbeError::InvalidParameter => STATUS_INVALID_PARAMETER,
    }
}

/// Probe `[addr, addr + len)` for reading by `mode`.
pub fn probe_read(addr: usize, len: usize, align: usize, mode: i8) -> Result<(), NTSTATUS> {
    if !is_user(mode) {
        return Ok(());
    }
    probe::check_range(addr as u64, len as u64, align as u64, USER_PROBE_ADDRESS)
        .map_err(map_probe)?;
    if !user::in_range(addr, len) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    Ok(())
}

/// Probe `[addr, addr + len)` for writing by `mode`, touching each page on
/// `UserMode` as Windows' `ProbeForWrite` does.
#[allow(dead_code)]
pub fn probe_write(addr: usize, len: usize, align: usize, mode: i8) -> Result<(), NTSTATUS> {
    probe_read(addr, len, align, mode)?;
    if is_user(mode) && len > 0 {
        user::probe_pages(addr, len).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    }
    Ok(())
}

/// Read a `Copy` value from `ptr` using fault-protected copy for `UserMode`.
///
/// # Safety
/// For `KernelMode`, `ptr` must be valid for reading `size_of::<T>()` bytes.
pub unsafe fn read<T: Copy>(ptr: *const T, mode: i8) -> Result<T, NTSTATUS> {
    if !is_user(mode) {
        // SAFETY: kernel-mode caller contract.
        return Ok(unsafe { ptr.read_unaligned() });
    }
    probe_read(ptr.addr(), size_of::<T>(), 1, mode)?;
    let mut slot = MaybeUninit::<T>::uninit();
    // SAFETY: `slot` is kernel stack memory; `ptr` is probed in user range.
    unsafe {
        user::copy(
            slot.as_mut_ptr().cast::<u8>(),
            ptr.cast::<u8>(),
            size_of::<T>(),
        )
    }
    .map_err(|_| STATUS_ACCESS_VIOLATION)?;
    // SAFETY: `user::copy` initialized all `size_of::<T>()` bytes.
    Ok(unsafe { slot.assume_init() })
}

/// Read an aligned `Copy` value from `ptr` (`align_of::<T>()` checked for `UserMode`).
///
/// # Safety
/// For `KernelMode`, `ptr` must be valid for reading `size_of::<T>()` bytes.
#[allow(dead_code)]
pub unsafe fn read_aligned<T: Copy>(ptr: *const T, mode: i8) -> Result<T, NTSTATUS> {
    if is_user(mode) {
        probe_read(ptr.addr(), size_of::<T>(), align_of::<T>(), mode)?;
    }
    // SAFETY: caller contract (kernel) or probed above (user).
    unsafe { read(ptr, mode) }
}

/// Write a `Copy` value to `ptr` using fault-protected copy for `UserMode`.
///
/// # Safety
/// For `KernelMode`, `ptr` must be valid for writing `size_of::<T>()` bytes.
pub unsafe fn write<T: Copy>(ptr: *mut T, value: T, mode: i8) -> Result<(), NTSTATUS> {
    if !is_user(mode) {
        // SAFETY: kernel-mode caller contract.
        unsafe { ptr.write_unaligned(value) };
        return Ok(());
    }
    probe_read(ptr.addr(), size_of::<T>(), 1, mode)?;
    // SAFETY: `&raw const value` is kernel stack memory; `ptr` is in user range.
    unsafe {
        user::copy(
            ptr.cast::<u8>(),
            core::ptr::from_ref(&value).cast::<u8>(),
            size_of::<T>(),
        )
    }
    .map_err(|_| STATUS_ACCESS_VIOLATION)
}

/// Write an aligned `Copy` value to `ptr` (`align_of::<T>()` checked for `UserMode`).
///
/// # Safety
/// For `KernelMode`, `ptr` must be valid for writing `size_of::<T>()` bytes.
#[allow(dead_code)]
pub unsafe fn write_aligned<T: Copy>(ptr: *mut T, value: T, mode: i8) -> Result<(), NTSTATUS> {
    if is_user(mode) {
        probe_read(ptr.addr(), size_of::<T>(), align_of::<T>(), mode)?;
    }
    // SAFETY: caller contract (kernel) or probed above (user).
    unsafe { write(ptr, value, mode) }
}

/// Zero-initialize a `#[repr(C)]` output struct, populate its fields via
/// `init`, and copy the full zero-padded byte image to caller memory `ptr`.
///
/// Starting from `MaybeUninit::zeroed()` and initializing fields in place
/// ensures any compiler-inserted padding bytes between struct fields are
/// deterministically zeroed and never leak kernel stack contents to user mode.
///
/// # Safety
/// - All-zero bytes must be a valid bit pattern for `T`.
/// - `init` must initialize fields in place rather than overwriting `*slot`
///   with a fresh struct literal whose padding bytes may be uninitialized.
/// - For `KernelMode`, `ptr` must be valid for writing `size_of::<T>()` bytes.
#[allow(dead_code)]
pub unsafe fn write_zeroed<T: Copy>(
    ptr: *mut T,
    init: impl FnOnce(&mut T),
    mode: i8,
) -> Result<(), NTSTATUS> {
    let mut slot = MaybeUninit::<T>::zeroed();
    // SAFETY: caller guarantees all-zero bytes are valid for `T`.
    init(unsafe { slot.assume_init_mut() });
    // SAFETY: `slot` was zero-initialized before field writes, so all
    // `size_of::<T>()` bytes (including padding) are initialized.
    let bytes = unsafe { core::slice::from_raw_parts(slot.as_ptr().cast::<u8>(), size_of::<T>()) };
    // SAFETY: `copy_to_caller` probes and fault-copies for `UserMode`.
    unsafe { copy_to_caller(ptr.cast::<u8>(), bytes, mode) }
}

/// Write an [`IO_STATUS_BLOCK`] to `ptr` with its 4-byte inter-field padding
/// deterministically zeroed so kernel stack contents are never read or leaked.
///
/// # Safety
/// For `KernelMode`, `ptr` must be valid for writing `size_of::<IO_STATUS_BLOCK>()` bytes.
pub unsafe fn write_iosb(
    ptr: *mut IO_STATUS_BLOCK,
    iosb: IO_STATUS_BLOCK,
    mode: i8,
) -> Result<(), NTSTATUS> {
    const _: () = {
        assert!(size_of::<IO_STATUS_BLOCK>() == 16);
        assert!(offset_of!(IO_STATUS_BLOCK, Status) == 0);
        assert!(offset_of!(IO_STATUS_BLOCK, Information) == 8);
    };
    let mut buf = [0u8; 16];
    buf[0..4].copy_from_slice(&iosb.Status.to_le_bytes());
    buf[8..16].copy_from_slice(&iosb.Information.to_le_bytes());
    // SAFETY: `copy_to_caller` probes and fault-copies for `UserMode`.
    unsafe { copy_to_caller(ptr.cast::<u8>(), &buf, mode) }
}

/// Write a [`UNICODE_STRING`] to `ptr` with its 4-byte inter-field padding
/// deterministically zeroed so kernel stack contents are never read or leaked.
///
/// # Safety
/// For `KernelMode`, `ptr` must be valid for writing `size_of::<UNICODE_STRING>()` bytes.
pub unsafe fn write_unicode_string(
    ptr: *mut UNICODE_STRING,
    us: UNICODE_STRING,
    mode: i8,
) -> Result<(), NTSTATUS> {
    const _: () = {
        assert!(size_of::<UNICODE_STRING>() == 16);
        assert!(offset_of!(UNICODE_STRING, Length) == 0);
        assert!(offset_of!(UNICODE_STRING, MaximumLength) == 2);
        assert!(offset_of!(UNICODE_STRING, Buffer) == 8);
    };
    let mut buf = [0u8; 16];
    buf[0..2].copy_from_slice(&us.Length.to_le_bytes());
    buf[2..4].copy_from_slice(&us.MaximumLength.to_le_bytes());
    buf[8..16].copy_from_slice(&us.Buffer.addr().to_le_bytes());
    // SAFETY: `copy_to_caller` probes and fault-copies for `UserMode`.
    unsafe { copy_to_caller(ptr.cast::<u8>(), &buf, mode) }
}

/// Copy `dst.len()` bytes from caller memory `src` into kernel slice `dst`.
///
/// # Safety
/// For `KernelMode`, `src` must be readable for `dst.len()` bytes.
pub unsafe fn copy_from_caller(dst: &mut [u8], src: *const u8, mode: i8) -> Result<(), NTSTATUS> {
    if dst.is_empty() {
        return Ok(());
    }
    if !is_user(mode) {
        // SAFETY: kernel-mode caller contract.
        unsafe { core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len()) };
        return Ok(());
    }
    probe_read(src.addr(), dst.len(), 1, mode)?;
    // SAFETY: `dst` is kernel memory; `src` is probed in user range.
    unsafe { user::copy(dst.as_mut_ptr(), src, dst.len()) }.map_err(|_| STATUS_ACCESS_VIOLATION)
}

/// Copy `src` from kernel memory into caller memory `dst`.
///
/// # Safety
/// For `KernelMode`, `dst` must be writable for `src.len()` bytes.
pub unsafe fn copy_to_caller(dst: *mut u8, src: &[u8], mode: i8) -> Result<(), NTSTATUS> {
    if src.is_empty() {
        return Ok(());
    }
    if !is_user(mode) {
        // SAFETY: kernel-mode caller contract.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
        return Ok(());
    }
    probe_read(dst.addr(), src.len(), 1, mode)?;
    // SAFETY: `src` is kernel memory; `dst` is probed in user range.
    unsafe { user::copy(dst, src.as_ptr(), src.len()) }.map_err(|_| STATUS_ACCESS_VIOLATION)
}

/// Copy `len` bytes from caller pointer `ptr` into a freshly allocated `Vec<u8>`.
///
/// # Safety
/// For `KernelMode`, `ptr` must be readable for `len` bytes (when `len > 0`).
pub unsafe fn capture_bytes(ptr: *const u8, len: usize, mode: i8) -> Result<Vec<u8>, NTSTATUS> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_CAPTURE_BYTES {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    if is_user(mode) {
        probe_read(ptr.addr(), len, 1, mode)?;
    } else if ptr.is_null() {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let mut out = Vec::new();
    if out.try_reserve_exact(len).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.resize(len, 0);
    // SAFETY: `out` has `len` bytes; caller contract or probed above.
    unsafe { copy_from_caller(&mut out, ptr, mode) }?;
    Ok(out)
}

/// Capture a caller `UNICODE_STRING` into kernel memory.
///
/// A null `ptr` returns an empty `Vec<u16>`. For `UserMode`, validates
/// alignment and bounds of both the `UNICODE_STRING` header and its UTF-16
/// buffer.
///
/// # Safety
/// For `KernelMode`, `ptr` is null or points to a valid `UNICODE_STRING`.
pub unsafe fn capture_unicode_string(
    ptr: *const UNICODE_STRING,
    mode: i8,
) -> Result<Vec<u16>, NTSTATUS> {
    if ptr.is_null() {
        return Ok(Vec::new());
    }
    if !is_user(mode) {
        // SAFETY: kernel-mode caller contract.
        return Ok(unsafe { crate::rtl::copy_unicode(ptr) });
    }
    // SAFETY: `read` probes and fault-copies from user memory.
    let header = unsafe { read(ptr, mode) }?;
    let units = probe::check_unicode_string(
        header.Length,
        header.MaximumLength,
        header.Buffer.addr() as u64,
        USER_PROBE_ADDRESS,
    )
    .map_err(map_probe)?;
    if units == 0 {
        return Ok(Vec::new());
    }
    let byte_len = units * 2;
    if !user::in_range(header.Buffer.addr(), byte_len) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let mut out = Vec::new();
    if out.try_reserve_exact(units).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.resize(units, 0);
    // SAFETY: `out` holds `byte_len` writable bytes; `header.Buffer` is probed.
    unsafe {
        user::copy(
            out.as_mut_ptr().cast::<u8>(),
            header.Buffer.cast::<u8>(),
            byte_len,
        )
    }
    .map_err(|_| STATUS_ACCESS_VIOLATION)?;
    Ok(out)
}

/// Kernel copy of a caller's `OBJECT_ATTRIBUTES`.
pub struct CapturedObjectAttributes {
    pub root: *mut c_void,
    pub name: Option<Vec<u16>>,
    pub attributes: u32,
    pub security_descriptor: *mut c_void,
    pub qos: Option<SECURITY_QUALITY_OF_SERVICE>,
}

/// Capture an optional `OBJECT_ATTRIBUTES` into kernel memory.
///
/// Validates `Length == size_of::<OBJECT_ATTRIBUTES>()` and
/// `OBJ_VALID_ATTRIBUTES`. For `UserMode`, strips `OBJ_KERNEL_HANDLE` as
/// Windows' `ObpCaptureObjectAttributes` does.
///
/// # Safety
/// For `KernelMode`, `ptr` is null or points to a valid `OBJECT_ATTRIBUTES`.
pub unsafe fn capture_object_attributes(
    ptr: *const OBJECT_ATTRIBUTES,
    mode: i8,
) -> Result<Option<CapturedObjectAttributes>, NTSTATUS> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: kernel-mode contract or fault-protected user read.
    let raw = unsafe { read(ptr, mode) }?;
    if raw.Length as usize != size_of::<OBJECT_ATTRIBUTES>() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut attributes = raw.Attributes;
    if is_user(mode) {
        attributes &= !OBJ_KERNEL_HANDLE;
    }
    if attributes & !OBJ_VALID_ATTRIBUTES != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let name = if raw.ObjectName.is_null() {
        None
    } else {
        // SAFETY: kernel contract or fault-protected user capture.
        Some(unsafe { capture_unicode_string(raw.ObjectName, mode) }?)
    };
    let qos = if raw.SecurityQualityOfService.is_null() {
        None
    } else {
        // SAFETY: kernel contract or fault-protected user read.
        Some(unsafe {
            read(
                raw.SecurityQualityOfService
                    .cast::<SECURITY_QUALITY_OF_SERVICE>(),
                mode,
            )
        }?)
    };
    Ok(Some(CapturedObjectAttributes {
        root: raw.RootDirectory,
        name,
        attributes,
        security_descriptor: raw.SecurityDescriptor,
        qos,
    }))
}

impl CapturedObjectAttributes {
    /// Wrap the captured security descriptor pointer as a [`CallerInBuf`] using
    /// the same `PreviousMode` that produced this `CapturedObjectAttributes`.
    #[inline]
    pub fn security_descriptor_buf(&self, mode: i8) -> CallerInBuf {
        CallerInBuf {
            ptr: self.security_descriptor.cast(),
            mode,
        }
    }
}

/// Typed read-only pointer into caller memory, bound to the `PreviousMode` of
/// the system service call.
///
/// Constructed at the `register_services!` boundary thunk (`FromRawParam`);
/// safe service implementations read through [`Self::read`] without repeating
/// `PreviousMode` checks or raw-pointer safety contracts.
pub struct CallerIn<T> {
    ptr: *const T,
    mode: i8,
}

impl<T> Clone for CallerIn<T> {
    #[inline(always)]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for CallerIn<T> {}

impl<T> CallerIn<T> {
    /// Wrap a raw caller input pointer with its `PreviousMode`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for reading `T`.
    #[inline(always)]
    pub unsafe fn new(ptr: *const T, mode: i8) -> Self {
        Self { ptr, mode }
    }

    /// Construct a null `CallerIn<T>` for `mode`.
    #[inline(always)]
    pub const fn null(mode: i8) -> Self {
        Self {
            ptr: core::ptr::null(),
            mode,
        }
    }

    #[inline(always)]
    pub fn is_null(self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn mode(self) -> i8 {
        self.mode
    }

    #[inline(always)]
    pub fn as_raw(self) -> *const T {
        self.ptr
    }

    /// View this input pointer as an untyped byte buffer with the same `PreviousMode`.
    #[inline(always)]
    pub fn as_in_buf(self) -> CallerInBuf {
        CallerInBuf {
            ptr: self.ptr.cast(),
            mode: self.mode,
        }
    }
}

impl<T: Copy> CallerIn<T> {
    /// Fault-protected read of `T` from caller memory.
    #[inline]
    pub fn read(self) -> Result<T, NTSTATUS> {
        // SAFETY: `CallerIn` invariant guarantees kernel pointers are valid and
        // `capture::read` probes and fault-copies user pointers.
        unsafe { read(self.ptr, self.mode) }
    }

    /// Fault-protected read of an optional `T` (`Ok(None)` when null).
    #[inline]
    pub fn read_opt(self) -> Result<Option<T>, NTSTATUS> {
        if self.is_null() {
            Ok(None)
        } else {
            self.read().map(Some)
        }
    }
}

impl CallerIn<UNICODE_STRING> {
    /// Capture an optional caller `UNICODE_STRING` into a `Vec<u16>` (`Ok(Vec::new())` when null).
    #[inline]
    pub fn capture_unicode_string(self) -> Result<Vec<u16>, NTSTATUS> {
        // SAFETY: `CallerIn` invariant for kernel; `capture_unicode_string` probes/fault-copies user.
        unsafe { capture_unicode_string(self.ptr, self.mode) }
    }
}

impl CallerIn<OBJECT_ATTRIBUTES> {
    /// Capture an optional caller `OBJECT_ATTRIBUTES` into kernel memory.
    #[inline]
    pub fn capture_oa(self) -> Result<Option<CapturedObjectAttributes>, NTSTATUS> {
        // SAFETY: `CallerIn` invariant guarantees kernel pointers are valid and
        // `capture_object_attributes` probes and fault-copies user pointers.
        unsafe { capture_object_attributes(self.ptr, self.mode) }
    }
}

/// Typed write-only pointer into caller memory, bound to the `PreviousMode` of
/// the system service call.
pub struct CallerOut<T> {
    ptr: *mut T,
    mode: i8,
}

impl<T> Clone for CallerOut<T> {
    #[inline(always)]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for CallerOut<T> {}

impl<T> CallerOut<T> {
    /// Wrap a raw caller output pointer with its `PreviousMode`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for writing `T`.
    #[inline(always)]
    pub unsafe fn new(ptr: *mut T, mode: i8) -> Self {
        Self { ptr, mode }
    }

    /// Construct a null `CallerOut<T>` for `mode`.
    #[inline(always)]
    pub const fn null(mode: i8) -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            mode,
        }
    }

    #[inline(always)]
    pub fn is_null(self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn as_raw(self) -> *mut T {
        self.ptr
    }

    #[inline(always)]
    pub fn mode(self) -> i8 {
        self.mode
    }

    /// View this output pointer as an untyped byte buffer with the same `PreviousMode`.
    #[inline(always)]
    pub fn as_out_buf(self) -> CallerOutBuf {
        CallerOutBuf {
            ptr: self.ptr.cast(),
            mode: self.mode,
        }
    }

    /// Probe `[self, self + size_of::<T>())` for writing with alignment `align`.
    #[inline]
    pub fn probe_write(self, align: usize) -> Result<(), NTSTATUS> {
        probe_write(self.ptr.addr(), size_of::<T>(), align, self.mode)
    }
}

impl<T: Copy> CallerOut<T> {
    /// Fault-protected write of `value` to caller memory.
    #[inline]
    pub fn write(self, value: T) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerOut` invariant guarantees kernel pointers are valid
        // and `capture::write` probes and fault-copies user pointers.
        unsafe { write(self.ptr, value, self.mode) }
    }

    /// Fault-protected write of `value` when non-null (no-op when null).
    #[inline]
    pub fn write_opt(self, value: T) -> Result<(), NTSTATUS> {
        if self.is_null() {
            Ok(())
        } else {
            self.write(value)
        }
    }
}

impl CallerOut<IO_STATUS_BLOCK> {
    /// Fault-protected write of an `IO_STATUS_BLOCK`, zeroing its 4-byte
    /// inter-field padding so uninitialized stack bytes never reach user mode.
    #[inline]
    pub fn write_iosb(self, iosb: IO_STATUS_BLOCK) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerOut` invariant for kernel; `capture::write_iosb` probes and
        // fault-copies for user.
        unsafe { write_iosb(self.ptr, iosb, self.mode) }
    }
}

/// Typed read-write pointer into caller memory, bound to `PreviousMode`.
pub struct CallerInOut<T> {
    ptr: *mut T,
    mode: i8,
}

impl<T> Clone for CallerInOut<T> {
    #[inline(always)]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for CallerInOut<T> {}

impl<T> CallerInOut<T> {
    /// Wrap a raw caller in/out pointer with its `PreviousMode`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for reading and writing
    /// the caller structure rooted at `T`.
    #[inline(always)]
    pub unsafe fn new(ptr: *mut T, mode: i8) -> Self {
        Self { ptr, mode }
    }

    /// Construct a null `CallerInOut<T>` for `mode`.
    #[inline(always)]
    pub const fn null(mode: i8) -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            mode,
        }
    }

    #[inline(always)]
    pub fn is_null(self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn mode(self) -> i8 {
        self.mode
    }

    /// View this in/out pointer as a read-only `CallerIn<T>`.
    #[inline(always)]
    pub fn as_in(self) -> CallerIn<T> {
        CallerIn {
            ptr: self.ptr,
            mode: self.mode,
        }
    }

    /// View this in/out pointer as a write-only `CallerOut<T>`.
    #[inline(always)]
    pub fn as_out(self) -> CallerOut<T> {
        CallerOut {
            ptr: self.ptr,
            mode: self.mode,
        }
    }

    /// View this in/out pointer as an untyped read-only byte buffer.
    #[inline(always)]
    pub fn as_in_buf(self) -> CallerInBuf {
        CallerInBuf {
            ptr: self.ptr.cast(),
            mode: self.mode,
        }
    }

    /// Fault-protected read of `U` at `byte_offset` bytes from the base pointer.
    #[inline]
    pub fn read_at<U: Copy>(self, byte_offset: usize) -> Result<U, NTSTATUS> {
        let p = self.ptr.cast::<u8>().wrapping_add(byte_offset).cast::<U>();
        // SAFETY: `CallerInOut` invariant for kernel; probed and fault-copied for user.
        unsafe { read(p, self.mode) }
    }

    /// Fault-protected write of `U` at `byte_offset` bytes from the base pointer.
    #[inline]
    pub fn write_at<U: Copy>(self, byte_offset: usize, value: U) -> Result<(), NTSTATUS> {
        let p = self.ptr.cast::<u8>().wrapping_add(byte_offset).cast::<U>();
        // SAFETY: `CallerInOut` invariant for kernel; probed and fault-copied for user.
        unsafe { write(p, value, self.mode) }
    }
}

impl<T: Copy> CallerInOut<T> {
    /// Fault-protected read of `T` from caller memory.
    #[inline]
    pub fn read(self) -> Result<T, NTSTATUS> {
        // SAFETY: `CallerInOut` invariant for kernel; probed and fault-copied for user.
        unsafe { read(self.ptr, self.mode) }
    }

    /// Fault-protected write of `value` to caller memory.
    #[inline]
    pub fn write(self, value: T) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerInOut` invariant for kernel; probed and fault-copied for user.
        unsafe { write(self.ptr, value, self.mode) }
    }
}

impl CallerInOut<UNICODE_STRING> {
    /// Wrap a nested caller output buffer pointer (`UNICODE_STRING.Buffer`)
    /// with the same `PreviousMode`.
    #[inline(always)]
    pub fn nested_out_buf(self, ptr: *mut u8) -> CallerOutBuf {
        CallerOutBuf {
            ptr,
            mode: self.mode,
        }
    }

    /// Fault-protected write of a `UNICODE_STRING`, zeroing its 4-byte
    /// inter-field padding so uninitialized stack bytes never reach user mode.
    #[inline]
    pub fn write_unicode_string(self, value: UNICODE_STRING) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerInOut` invariant for kernel; `capture::write_unicode_string`
        // probes and fault-copies for user.
        unsafe { write_unicode_string(self.ptr, value, self.mode) }
    }
}

/// Untyped read-only byte buffer in caller memory, bound to `PreviousMode`.
#[derive(Clone, Copy)]
pub struct CallerInBuf {
    ptr: *const u8,
    mode: i8,
}

impl CallerInBuf {
    /// Wrap a raw caller read-only buffer pointer with its `PreviousMode`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must satisfy the service's buffer contract.
    #[inline(always)]
    pub unsafe fn new(ptr: *const u8, mode: i8) -> Self {
        Self { ptr, mode }
    }

    /// Construct a null `CallerInBuf` for `mode`.
    #[inline(always)]
    pub const fn null(mode: i8) -> Self {
        Self {
            ptr: core::ptr::null(),
            mode,
        }
    }

    #[inline(always)]
    pub fn is_null(self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn mode(self) -> i8 {
        self.mode
    }

    #[inline(always)]
    pub fn as_raw(self) -> *const u8 {
        self.ptr
    }

    #[inline(always)]
    pub fn addr(self) -> usize {
        self.ptr.addr()
    }

    /// Copy `len` bytes from caller memory into a freshly allocated `Vec<u8>`.
    #[inline]
    pub fn capture_bytes(self, len: usize) -> Result<Vec<u8>, NTSTATUS> {
        // SAFETY: `CallerInBuf` invariant for kernel; probed and fault-copied for user.
        unsafe { capture_bytes(self.ptr, len, self.mode) }
    }

    /// Copy bytes from caller memory into `dst`.
    #[inline]
    pub fn copy_to_slice(self, dst: &mut [u8]) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerInBuf` invariant for kernel; probed and fault-copied for user.
        unsafe { copy_from_caller(dst, self.ptr, self.mode) }
    }

    /// Return a `CallerInBuf` shifted by `byte_offset` bytes.
    #[inline(always)]
    pub fn offset(self, byte_offset: usize) -> Self {
        Self {
            ptr: self.ptr.wrapping_add(byte_offset),
            mode: self.mode,
        }
    }

    /// Wrap a nested caller pointer read from this buffer as a `CallerIn<U>`
    /// bound to the same `PreviousMode`.
    #[inline(always)]
    pub fn nested_in<U>(self, ptr: *const U) -> CallerIn<U> {
        CallerIn {
            ptr,
            mode: self.mode,
        }
    }

    /// Wrap a nested read-only byte pointer read from this buffer as a
    /// `CallerInBuf` bound to the same `PreviousMode`.
    #[inline(always)]
    pub fn nested_in_buf(self, ptr: *const u8) -> CallerInBuf {
        CallerInBuf {
            ptr,
            mode: self.mode,
        }
    }

    /// Wrap a nested write-only pointer read from this buffer as a
    /// `CallerOut<U>` bound to the same `PreviousMode`.
    #[inline(always)]
    pub fn nested_out<U>(self, ptr: *mut U) -> CallerOut<U> {
        CallerOut {
            ptr,
            mode: self.mode,
        }
    }

    /// Probe `[self, self + len)` for reading with alignment `align`.
    #[inline]
    pub fn probe_read(self, len: usize, align: usize) -> Result<(), NTSTATUS> {
        probe_read(self.ptr.addr(), len, align, self.mode)
    }

    /// Fault-protected read of `T` at offset 0.
    #[inline]
    pub fn read<T: Copy>(self) -> Result<T, NTSTATUS> {
        // SAFETY: `CallerInBuf` invariant for kernel; probed and fault-copied for user.
        unsafe { read(self.ptr.cast::<T>(), self.mode) }
    }

    /// Fault-protected read of `T` at `byte_offset` bytes from the base pointer.
    #[inline]
    pub fn read_at<T: Copy>(self, byte_offset: usize) -> Result<T, NTSTATUS> {
        let p = self.ptr.wrapping_add(byte_offset).cast::<T>();
        // SAFETY: `CallerInBuf` invariant for kernel; probed and fault-copied for user.
        unsafe { read(p, self.mode) }
    }

    /// Read a caller pointer field at `byte_offset` and wrap it as a nested
    /// [`CallerInBuf`] with the same `PreviousMode`.
    #[inline]
    pub fn read_ptr_at(self, byte_offset: usize) -> Result<CallerInBuf, NTSTATUS> {
        let raw = self.read_at::<usize>(byte_offset)?;
        Ok(CallerInBuf {
            ptr: core::ptr::with_exposed_provenance(raw),
            mode: self.mode,
        })
    }

    /// Capture a binary Windows SID from this caller pointer via `se::capture_sid`.
    #[inline]
    pub fn capture_sid(self) -> Result<Vec<u8>, NTSTATUS> {
        // SAFETY: `CallerInBuf` invariant for kernel; `se::capture_sid` probes/copies/validates for user.
        unsafe { crate::se::capture_sid(self.ptr, self.mode) }
    }

    /// Capture an `ACL` from this caller pointer via `se::capture_acl`.
    #[inline]
    pub fn capture_acl(self) -> Result<Vec<u8>, NTSTATUS> {
        // SAFETY: `CallerInBuf` invariant for kernel; `se::capture_acl` probes/copies/validates for user.
        unsafe { crate::se::capture_acl(self.ptr, self.mode) }
    }

    /// Capture a self-relative or absolute security descriptor via `se::capture_sd`.
    #[inline]
    pub fn capture_sd(self) -> Result<crate::se::Copies, NTSTATUS> {
        // SAFETY: `CallerInBuf` invariant for kernel; `se::capture_sd` probes/copies/validates for user.
        unsafe { crate::se::capture_sd(self.ptr.cast(), self.mode) }
    }
}

/// Untyped write-only byte buffer in caller memory, bound to `PreviousMode`.
#[derive(Clone, Copy)]
pub struct CallerOutBuf {
    ptr: *mut u8,
    mode: i8,
}

impl CallerOutBuf {
    /// Wrap a raw caller write-only buffer pointer with its `PreviousMode`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must satisfy the service's buffer contract.
    #[inline(always)]
    pub unsafe fn new(ptr: *mut u8, mode: i8) -> Self {
        Self { ptr, mode }
    }

    #[inline(always)]
    pub fn is_null(self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn mode(self) -> i8 {
        self.mode
    }

    #[inline(always)]
    pub fn addr(self) -> usize {
        self.ptr.addr()
    }

    /// Fault-protected write of `T` at offset 0.
    #[inline]
    pub fn write<T: Copy>(self, value: T) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerOutBuf` invariant for kernel; probed and fault-copied for user.
        unsafe { write(self.ptr.cast::<T>(), value, self.mode) }
    }

    /// Fault-protected write of `T` at `byte_offset` bytes from the base pointer.
    #[inline]
    pub fn write_at<T: Copy>(self, byte_offset: usize, value: T) -> Result<(), NTSTATUS> {
        let p = self.ptr.wrapping_add(byte_offset).cast::<T>();
        // SAFETY: `CallerOutBuf` invariant for kernel; probed and fault-copied for user.
        unsafe { write(p, value, self.mode) }
    }

    /// Fault-protected copy of `src` into caller memory.
    #[inline]
    pub fn copy_from_slice(self, src: &[u8]) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerOutBuf` invariant for kernel; probed and fault-copied for user.
        unsafe { copy_to_caller(self.ptr, src, self.mode) }
    }

    /// Return a `CallerOutBuf` shifted by `byte_offset` bytes.
    #[inline(always)]
    pub fn offset(self, byte_offset: usize) -> Self {
        Self {
            ptr: self.ptr.wrapping_add(byte_offset),
            mode: self.mode,
        }
    }
}

/// Untyped read-write byte buffer in caller memory, bound to `PreviousMode`.
#[derive(Clone, Copy)]
pub struct CallerInOutBuf {
    ptr: *mut u8,
    mode: i8,
}

impl CallerInOutBuf {
    /// Wrap a raw caller read-write buffer pointer with its `PreviousMode`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must satisfy the service's buffer contract.
    #[inline(always)]
    pub unsafe fn new(ptr: *mut u8, mode: i8) -> Self {
        Self { ptr, mode }
    }

    #[inline(always)]
    pub fn is_null(self) -> bool {
        self.ptr.is_null()
    }

    /// View this buffer as a read-only [`CallerInBuf`].
    #[inline(always)]
    pub fn as_in_buf(self) -> CallerInBuf {
        CallerInBuf {
            ptr: self.ptr.cast_const(),
            mode: self.mode,
        }
    }

    /// `PreviousMode` captured when this buffer handle was created.
    #[inline(always)]
    pub fn mode(self) -> i8 {
        self.mode
    }

    /// Raw caller pointer (for kernel-mode-only paths after verifying `!is_user(mode)`).
    #[inline(always)]
    pub fn as_raw_mut(self) -> *mut u8 {
        self.ptr
    }

    /// Raw numeric address of the caller buffer (for range checks and nested pointer construction).
    #[inline(always)]
    pub fn addr(self) -> usize {
        self.ptr.addr()
    }

    /// Write a `UNICODE_STRING` at offset 0 with inter-field padding deterministically zeroed.
    #[inline]
    pub fn write_unicode_string(self, value: UNICODE_STRING) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerInOutBuf` invariant for kernel; probed and fault-copied for user.
        unsafe { write_unicode_string(self.ptr.cast(), value, self.mode) }
    }

    /// Probe `[self, self + len)` for reading with alignment `align`.
    #[inline]
    pub fn probe_read(self, len: usize, align: usize) -> Result<(), NTSTATUS> {
        self.as_in_buf().probe_read(len, align)
    }

    /// Capture a `UNICODE_STRING` stored at the start of this buffer.
    #[inline]
    pub fn capture_unicode_string(self) -> Result<Vec<u16>, NTSTATUS> {
        // SAFETY: `CallerInOutBuf` invariant for kernel; probed and fault-copied for user.
        unsafe { capture_unicode_string(self.ptr.cast(), self.mode) }
    }

    /// View this buffer as a write-only [`CallerOutBuf`].
    #[inline(always)]
    pub fn as_out_buf(self) -> CallerOutBuf {
        CallerOutBuf {
            ptr: self.ptr,
            mode: self.mode,
        }
    }

    /// Fault-protected read of `T` at offset 0.
    #[inline]
    pub fn read<T: Copy>(self) -> Result<T, NTSTATUS> {
        self.as_in_buf().read()
    }

    /// Fault-protected write of `T` at offset 0.
    #[inline]
    pub fn write<T: Copy>(self, value: T) -> Result<(), NTSTATUS> {
        self.as_out_buf().write(value)
    }

    /// Fault-protected read of `T` at `byte_offset` bytes from the base pointer.
    #[inline]
    pub fn read_at<T: Copy>(self, byte_offset: usize) -> Result<T, NTSTATUS> {
        self.as_in_buf().read_at(byte_offset)
    }

    /// Fault-protected write of `T` at `byte_offset` bytes from the base pointer.
    #[inline]
    pub fn write_at<T: Copy>(self, byte_offset: usize, value: T) -> Result<(), NTSTATUS> {
        self.as_out_buf().write_at(byte_offset, value)
    }

    /// Copy bytes from caller memory into `dst`.
    #[inline]
    pub fn copy_to_slice(self, dst: &mut [u8]) -> Result<(), NTSTATUS> {
        self.as_in_buf().copy_to_slice(dst)
    }

    /// Copy `len` bytes from caller memory into a freshly allocated `Vec<u8>`.
    #[inline]
    pub fn capture_bytes(self, len: usize) -> Result<Vec<u8>, NTSTATUS> {
        self.as_in_buf().capture_bytes(len)
    }

    /// Fault-protected copy of `src` into caller memory.
    #[inline]
    pub fn copy_from_slice(self, src: &[u8]) -> Result<(), NTSTATUS> {
        self.as_out_buf().copy_from_slice(src)
    }
}

#[cfg(feature = "selftest")]
/// Exercise `capture` with a mapped user page, invalid/kernel pointers,
/// misalignment, `UNICODE_STRING`, and `OBJECT_ATTRIBUTES`.
pub fn self_test() -> Result<(), &'static str> {
    use nk_ntabi::io::USER_MODE;
    let va = user::USER_PROBE_ADDRESS - 2 * crate::mm::PAGE_SIZE as u64;
    user::map_pages(va, 1).map_err(|_| "capture test: cannot map user page")?;
    let result = (|| {
        let base = core::ptr::with_exposed_provenance_mut::<u8>(va as usize);
        // 1. Kernel pointer rejected for UserMode.
        let klocal = 0x1234_5678u32;
        // SAFETY: intentionally testing kernel-address rejection in UserMode.
        if unsafe { read(&raw const klocal, USER_MODE) } != Err(STATUS_ACCESS_VIOLATION) {
            return Err("capture::read accepted a kernel pointer from UserMode");
        }
        // 2. Misaligned aligned-read rejected with STATUS_DATATYPE_MISALIGNMENT.
        // SAFETY: testing alignment rejection in UserMode.
        let unaligned = unsafe { base.add(1).cast::<u32>() };
        // SAFETY: probed in UserMode.
        if unsafe { read_aligned(unaligned, USER_MODE) } != Err(STATUS_DATATYPE_MISALIGNMENT) {
            return Err("capture::read_aligned did not return STATUS_DATATYPE_MISALIGNMENT");
        }
        // 3. Unmapped user page rejected with STATUS_ACCESS_VIOLATION.
        let unmapped =
            core::ptr::with_exposed_provenance::<u32>(va as usize + crate::mm::PAGE_SIZE);
        // SAFETY: probed in UserMode.
        if unsafe { read(unmapped, USER_MODE) } != Err(STATUS_ACCESS_VIOLATION) {
            return Err("capture::read on unmapped page did not return STATUS_ACCESS_VIOLATION");
        }
        // 4. Write + read round trip on mapped user page.
        let word = base.cast::<u64>();
        // SAFETY: mapped user page.
        unsafe { write_aligned(word, 0xDEAD_BEEF_CAFE_BABEu64, USER_MODE) }
            .map_err(|_| "capture::write_aligned failed on mapped user page")?;
        // SAFETY: mapped user page.
        let got = unsafe { read_aligned(word, USER_MODE) }
            .map_err(|_| "capture::read_aligned failed on mapped user page")?;
        if got != 0xDEAD_BEEF_CAFE_BABE {
            return Err("capture write/read round trip mismatch");
        }
        // 5. OBJECT_ATTRIBUTES + UNICODE_STRING capture strips OBJ_KERNEL_HANDLE.
        let chars: [u16; 2] = [u16::from(b'O'), u16::from(b'K')];
        // SAFETY: mapped user page.
        let str_buf = unsafe { base.add(0x100).cast::<u16>() };
        // SAFETY: mapped user page.
        unsafe { copy_to_caller(str_buf.cast(), &[b'O', 0, b'K', 0], USER_MODE) }
            .map_err(|_| "copy_to_caller failed for string")?;
        // SAFETY: mapped user page.
        let us_ptr = unsafe { base.add(0x120).cast::<UNICODE_STRING>() };
        // SAFETY: mapped user page.
        unsafe {
            // Poison the user slot first so we verify `write_unicode_string` zeroes padding.
            copy_to_caller(us_ptr.cast::<u8>(), &[0xAAu8; 16], USER_MODE)
                .map_err(|_| "poison UNICODE_STRING failed")?;
            write_unicode_string(
                us_ptr,
                UNICODE_STRING {
                    Length: 4,
                    MaximumLength: 4,
                    Buffer: str_buf,
                },
                USER_MODE,
            )
        }
        .map_err(|_| "write_unicode_string failed")?;
        let mut us_raw = [0u8; 16];
        // SAFETY: mapped user page.
        unsafe { copy_from_caller(&mut us_raw, us_ptr.cast::<u8>(), USER_MODE) }
            .map_err(|_| "read back UNICODE_STRING raw bytes failed")?;
        if us_raw[4..8] != [0, 0, 0, 0] {
            return Err("write_unicode_string did not zero inter-field padding");
        }
        // Verify `write_iosb` zeroes inter-field padding as well.
        // SAFETY: mapped user page.
        let iosb_ptr = unsafe { base.add(0x130).cast::<IO_STATUS_BLOCK>() };
        // SAFETY: mapped user page.
        unsafe {
            copy_to_caller(iosb_ptr.cast::<u8>(), &[0xBBu8; 16], USER_MODE)
                .map_err(|_| "poison IO_STATUS_BLOCK failed")?;
            write_iosb(
                iosb_ptr,
                IO_STATUS_BLOCK {
                    Status: STATUS_SUCCESS,
                    Information: 0x1234,
                },
                USER_MODE,
            )
        }
        .map_err(|_| "write_iosb failed")?;
        let mut iosb_raw = [0u8; 16];
        // SAFETY: mapped user page.
        unsafe { copy_from_caller(&mut iosb_raw, iosb_ptr.cast::<u8>(), USER_MODE) }
            .map_err(|_| "read back IO_STATUS_BLOCK raw bytes failed")?;
        if iosb_raw[4..8] != [0, 0, 0, 0] {
            return Err("write_iosb did not zero inter-field padding");
        }
        // SAFETY: mapped user page.
        let oa_ptr = unsafe { base.add(0x140).cast::<OBJECT_ATTRIBUTES>() };
        // SAFETY: mapped user page.
        unsafe {
            write(
                oa_ptr,
                OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: us_ptr.cast_const(),
                    Attributes: 0x40 | OBJ_KERNEL_HANDLE,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                },
                USER_MODE,
            )
        }
        .map_err(|_| "write OBJECT_ATTRIBUTES failed")?;
        // SAFETY: mapped user page.
        let oa = unsafe { capture_object_attributes(oa_ptr, USER_MODE) }
            .map_err(|_| "capture_object_attributes failed")?
            .ok_or("capture_object_attributes returned None")?;
        if oa.attributes != 0x40 || oa.name.as_deref() != Some(&chars[..]) {
            return Err("capture_object_attributes did not strip OBJ_KERNEL_HANDLE or copy name");
        }
        Ok(())
    })();
    user::unmap_pages(va, 1);
    result
}
