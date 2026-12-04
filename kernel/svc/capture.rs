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

use super::pod::{FromBytes, IntoBytes};
use crate::ke::thread;
use crate::mm::user::{self, USER_PROBE_ADDRESS};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::marker::PhantomData;
use core::mem::{MaybeUninit, offset_of, size_of};
use nk_mm::probe::{self, ProbeError};
use nk_ntabi::io::{IO_STATUS_BLOCK, KERNEL_MODE, UNICODE_STRING};
use nk_ntabi::ob::{OBJ_KERNEL_HANDLE, OBJ_VALID_ATTRIBUTES, OBJECT_ATTRIBUTES};
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::*;
use nk_ob::handles::Mode;

/// Typed `KPROCESSOR_MODE` replacing raw `i8` mode flags inside the syscall
/// boundary (`SVC-6`).
#[repr(i8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PreviousMode {
    Kernel = 0,
    User = 1,
}

impl PreviousMode {
    /// Convert a raw NT `KPROCESSOR_MODE` (`0` = Kernel, non-zero = User).
    #[inline]
    pub const fn from_raw(raw: i8) -> Self {
        if raw == KERNEL_MODE {
            Self::Kernel
        } else {
            Self::User
        }
    }

    /// Raw NT `KPROCESSOR_MODE` representation (`0` or `1`).
    #[inline]
    #[allow(dead_code)] // Consumed by syscall boundary migration (Commit 5b/5c).
    pub const fn as_i8(self) -> i8 {
        self as i8
    }

    /// Whether this mode represents a user-mode caller.
    #[inline]
    pub const fn is_user(self) -> bool {
        matches!(self, Self::User)
    }

    /// Whether this mode represents a kernel-mode caller.
    #[inline]
    pub const fn is_kernel(self) -> bool {
        matches!(self, Self::Kernel)
    }

    /// Convert to [`nk_ob::handles::Mode`] for handle-table lookups.
    #[inline]
    pub const fn handle_mode(self) -> Mode {
        match self {
            Self::Kernel => Mode::Kernel,
            Self::User => Mode::User,
        }
    }
}

/// Scoped, non-`Send`, non-`Sync` token representing the calling context of a
/// single system service invocation (`SVC-6`).
///
/// Only the syscall boundary (`from_current_thread`) or explicitly `unsafe`
/// kernel-internal callers (`Requestor::kernel`) may construct a `Requestor`,
/// so `#![deny(unsafe_code)]` service bodies cannot forge `PreviousMode::Kernel`
/// to bypass handle-access or pointer-probe checks.
pub struct Requestor<'s> {
    mode: PreviousMode,
    _scope: PhantomData<&'s ()>,
    _not_send_sync: PhantomData<*const ()>,
}

impl<'s> Requestor<'s> {
    /// Capture the current thread's `KTHREAD.PreviousMode` at a syscall boundary.
    ///
    /// Safe because `PreviousMode` can only be mutated via `unsafe`
    /// `ke::thread::set_previous_mode` (or `with_kernel_previous_mode`), so safe
    /// service code cannot forge `PreviousMode::Kernel` during a `UserMode` call.
    #[inline]
    pub fn from_current_thread() -> Self {
        Self {
            mode: PreviousMode::from_raw(thread::previous_mode()),
            _scope: PhantomData,
            _not_send_sync: PhantomData,
        }
    }

    /// Mint a `Requestor` from an explicit `PreviousMode`.
    ///
    /// # Safety
    /// `mode` must accurately reflect the trustworthiness of the caller whose
    /// handles/pointers will be validated with this `Requestor`. Minting
    /// `PreviousMode::Kernel` for user-supplied handles or pointers bypasses
    /// handle access checks and user-range probing.
    #[inline]
    #[allow(dead_code)] // Consumed by syscall boundary migration (Commit 5b/5c).
    pub unsafe fn from_mode(mode: PreviousMode) -> Self {
        Self {
            mode,
            _scope: PhantomData,
            _not_send_sync: PhantomData,
        }
    }

    /// Mint a `PreviousMode::Kernel` requestor for kernel-internal operations.
    ///
    /// # Safety
    /// The caller must be executing a kernel-internal operation whose handles
    /// and pointers originate from trusted kernel code, not from an untrusted
    /// user-mode caller.
    #[inline]
    #[allow(dead_code)] // Consumed by syscall boundary migration (Commit 5b/5c).
    pub unsafe fn kernel() -> Self {
        Self {
            mode: PreviousMode::Kernel,
            _scope: PhantomData,
            _not_send_sync: PhantomData,
        }
    }

    /// The caller's `PreviousMode`.
    #[inline]
    #[allow(dead_code)] // Consumed by syscall boundary migration (Commit 5b/5c).
    pub const fn mode(&self) -> PreviousMode {
        self.mode
    }

    /// Whether the caller is in `UserMode`.
    #[inline]
    pub const fn is_user(&self) -> bool {
        self.mode.is_user()
    }

    /// Whether the caller is in `KernelMode`.
    #[inline]
    #[allow(dead_code)] // Consumed by syscall boundary migration (Commit 5b/5c).
    pub const fn is_kernel(&self) -> bool {
        self.mode.is_kernel()
    }

    /// Raw NT `KPROCESSOR_MODE` (`KERNEL_MODE` or `USER_MODE`).
    #[inline]
    pub const fn raw_mode(&self) -> i8 {
        self.mode.as_i8()
    }

    /// Handle-table mode matching this requestor.
    #[inline]
    pub const fn handle_mode(&self) -> Mode {
        self.mode.handle_mode()
    }
}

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
        if len > 0 && addr == 0 {
            return Err(STATUS_ACCESS_VIOLATION);
        }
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
/// Rejects null pointers with `STATUS_ACCESS_VIOLATION` in every mode.
///
/// # Safety
/// For `KernelMode`, `ptr` must be null or valid for reading `size_of::<T>()` bytes.
pub unsafe fn read<T: FromBytes>(ptr: *const T, mode: i8) -> Result<T, NTSTATUS> {
    if ptr.is_null() {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if !is_user(mode) {
        // SAFETY: kernel-mode caller contract; non-null checked above.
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

/// Write a `IntoBytes` value to `ptr` using fault-protected copy for `UserMode`.
///
/// Rejects null pointers with `STATUS_ACCESS_VIOLATION` in every mode.
///
/// # Safety
/// For `KernelMode`, `ptr` must be null or valid for writing `size_of::<T>()` bytes.
pub unsafe fn write<T: IntoBytes>(ptr: *mut T, value: T, mode: i8) -> Result<(), NTSTATUS> {
    if ptr.is_null() {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if !is_user(mode) {
        // SAFETY: kernel-mode caller contract; non-null checked above.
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
/// Rejects null `src` when `dst` is non-empty in every mode.
///
/// # Safety
/// For `KernelMode`, `src` must be null or readable for `dst.len()` bytes.
pub unsafe fn copy_from_caller(dst: &mut [u8], src: *const u8, mode: i8) -> Result<(), NTSTATUS> {
    if dst.is_empty() {
        return Ok(());
    }
    if src.is_null() {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if !is_user(mode) {
        // SAFETY: kernel-mode caller contract; non-null checked above.
        unsafe { core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len()) };
        return Ok(());
    }
    probe_read(src.addr(), dst.len(), 1, mode)?;
    // SAFETY: `dst` is kernel memory; `src` is probed in user range.
    unsafe { user::copy(dst.as_mut_ptr(), src, dst.len()) }.map_err(|_| STATUS_ACCESS_VIOLATION)
}

/// Copy `src` from kernel memory into caller memory `dst`.
///
/// Rejects null `dst` when `src` is non-empty in every mode.
///
/// # Safety
/// For `KernelMode`, `dst` must be null or writable for `src.len()` bytes.
pub unsafe fn copy_to_caller(dst: *mut u8, src: &[u8], mode: i8) -> Result<(), NTSTATUS> {
    if src.is_empty() {
        return Ok(());
    }
    if dst.is_null() {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if !is_user(mode) {
        // SAFETY: kernel-mode caller contract; non-null checked above.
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

/// Kernel-owned copy of a caller's `OBJECT_ATTRIBUTES` (`SVC-3`).
///
/// All fields are private and `SecurityDescriptor` is captured eagerly into
/// kernel-owned [`crate::se::Copies`] at `capture_object_attributes` time so
/// no raw caller pointer or mismatched `PreviousMode` survives capture.
pub struct CapturedObjectAttributes {
    root: *mut c_void,
    name: Option<Vec<u16>>,
    attributes: u32,
    security_descriptor: Option<Result<crate::se::Copies, NTSTATUS>>,
    qos: Option<SECURITY_QUALITY_OF_SERVICE>,
    mode: PreviousMode,
}

/// Capture an optional `OBJECT_ATTRIBUTES` into kernel memory.
///
/// Validates `Length == size_of::<OBJECT_ATTRIBUTES>()`, `OBJ_VALID_ATTRIBUTES`,
/// and eagerly captures any non-null `ObjectName`, `SecurityDescriptor`, and
/// `SecurityQualityOfService` into kernel-owned memory. For `UserMode`, strips
/// `OBJ_KERNEL_HANDLE` as Windows' `ObpCaptureObjectAttributes` does.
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
    let security_descriptor = if raw.SecurityDescriptor.is_null() {
        None
    } else {
        // SAFETY: kernel contract or fault-protected user SD capture (`SVC-3`).
        // Errors are stored rather than returned eagerly so operations that
        // ignore creation SDs (e.g. `NtCreateKey` opening an existing key)
        // match Windows error precedence without retaining any raw pointer.
        Some(unsafe { crate::se::capture_sd(raw.SecurityDescriptor, mode) })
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
        security_descriptor,
        qos,
        mode: PreviousMode::from_raw(mode),
    }))
}

impl CapturedObjectAttributes {
    /// Captured `RootDirectory` handle value (not a dereferenceable pointer).
    #[inline]
    pub fn root(&self) -> *mut c_void {
        self.root
    }

    /// Borrow the captured `ObjectName` UTF-16 slice, if present.
    #[inline]
    pub fn name(&self) -> Option<&[u16]> {
        self.name.as_deref()
    }

    /// Take ownership of the captured `ObjectName` buffer, if present.
    #[inline]
    pub fn take_name(&mut self) -> Option<Vec<u16>> {
        self.name.take()
    }

    /// Consume `self` and return the captured `ObjectName` buffer, if present.
    #[inline]
    pub fn into_name(self) -> Option<Vec<u16>> {
        self.name
    }

    /// Sanitized `Attributes` bitmask (`OBJ_KERNEL_HANDLE` stripped for `UserMode`).
    #[inline]
    pub fn attributes(&self) -> u32 {
        self.attributes
    }

    /// Captured `SecurityQualityOfService`, if present.
    #[inline]
    pub fn qos(&self) -> Option<SECURITY_QUALITY_OF_SERVICE> {
        self.qos
    }

    /// Eagerly captured `SecurityDescriptor`, if present.
    #[inline]
    pub fn security_descriptor(&self) -> Result<Option<&crate::se::Copies>, NTSTATUS> {
        match &self.security_descriptor {
            None => Ok(None),
            Some(Ok(sd)) => Ok(Some(sd)),
            Some(Err(st)) => Err(*st),
        }
    }

    /// Whether the caller provided an explicit `SecurityDescriptor`.
    #[inline]
    pub fn has_security_descriptor(&self) -> bool {
        self.security_descriptor.is_some()
    }

    /// `PreviousMode` under which this `OBJECT_ATTRIBUTES` was captured.
    #[inline]
    pub fn mode(&self) -> PreviousMode {
        self.mode
    }
}

/// Read an optional caller `u32` length pointer at a syscall boundary thunk.
///
/// Returns `Ok(0)` when `ptr` is null, or propagates the exact capture fault
/// `NTSTATUS` when `ptr` is non-null and unreadable.
///
/// # Safety
/// For `KernelMode`, `ptr` is null or readable as `u32`.
#[inline]
pub unsafe fn read_len_u32(ptr: *const u32, mode: i8) -> Result<usize, NTSTATUS> {
    if ptr.is_null() {
        return Ok(0);
    }
    // SAFETY: per the contract; fault-protected for `UserMode`.
    unsafe { read(ptr, mode) }.map(|v| v as usize)
}

/// Read an optional caller `usize` length pointer at a syscall boundary thunk.
///
/// Returns `Ok(0)` when `ptr` is null, or propagates the exact capture fault
/// `NTSTATUS` when `ptr` is non-null and unreadable.
///
/// # Safety
/// For `KernelMode`, `ptr` is null or readable as `usize`.
#[inline]
pub unsafe fn read_len_usize(ptr: *const usize, mode: i8) -> Result<usize, NTSTATUS> {
    if ptr.is_null() {
        return Ok(0);
    }
    // SAFETY: per the contract; fault-protected for `UserMode`.
    unsafe { read(ptr, mode) }
}

/// Opaque caller virtual address, key, or context token (`SVC-9`, `SVC-10`).
///
/// Wraps pointer-sized system-call arguments that the kernel treats strictly as
/// opaque numbers (base addresses, APC routines/contexts, completion keys,
/// enlistment keys, port contexts, thread IDs) and never dereferences directly.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct UserVa(usize);

impl UserVa {
    /// Null (`0`) address.
    pub const NULL: Self = Self(0);

    /// Construct from a raw address integer.
    #[inline(always)]
    pub const fn from_usize(addr: usize) -> Self {
        Self(addr)
    }

    /// Raw address value as `usize`.
    #[inline(always)]
    pub const fn addr(self) -> usize {
        self.0
    }

    /// Raw address value as `u64`.
    #[inline(always)]
    pub const fn as_u64(self) -> u64 {
        self.0 as u64
    }

    /// Whether the address is zero (`NULL`).
    #[inline(always)]
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

/// Optional pointer parameter whose feature is not yet implemented (`SVC-10`).
///
/// Replaces `Caller*Buf[0]` silent-ignore placeholders so the syscall boundary
/// records whether a non-null pointer was supplied and services can reject
/// unsupported non-null inputs explicitly (`reject_if_present`) instead of
/// silently discarding them.
#[derive(Clone, Copy, Debug)]
pub struct Unsupported {
    present: bool,
}

impl Unsupported {
    /// Wrap a raw optional pointer parameter at the syscall boundary.
    #[inline(always)]
    pub const fn from_present(present: bool) -> Self {
        Self { present }
    }

    /// Construct a null (absent) `Unsupported` placeholder.
    #[inline(always)]
    pub const fn absent() -> Self {
        Self { present: false }
    }

    /// Reject a non-null caller pointer with `STATUS_NOT_SUPPORTED`.
    #[inline(always)]
    pub const fn reject_if_present(self) -> Result<(), NTSTATUS> {
        if self.present {
            Err(STATUS_NOT_SUPPORTED)
        } else {
            Ok(())
        }
    }
}

/// Kernel-only pointer parameter (`CM-1`): automatically nullified when
/// constructed under `UserMode` at the syscall thunk so safe service code can
/// never accidentally dereference or queue a user-supplied pointer as a kernel
/// structure (e.g. `NtNotifyChangeKey`'s `WORK_QUEUE_ITEM`).
pub struct KernelOnlyPtr<T> {
    ptr: *mut T,
}

impl<T> Clone for KernelOnlyPtr<T> {
    #[inline(always)]
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for KernelOnlyPtr<T> {}

impl<T> KernelOnlyPtr<T> {
    /// Wrap a raw pointer at the syscall thunk, clearing it for `UserMode`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or satisfy the NT kernel-mode
    /// service contract for `*mut T`.
    #[inline(always)]
    pub unsafe fn new(ptr: *mut T, mode: i8) -> Self {
        Self {
            ptr: if is_user(mode) {
                core::ptr::null_mut()
            } else {
                ptr
            },
        }
    }

    /// Return the validated kernel pointer if non-null (always `None` for `UserMode`).
    #[inline(always)]
    pub const fn as_kernel_ptr(self) -> Option<*mut T> {
        if self.ptr.is_null() {
            None
        } else {
            Some(self.ptr)
        }
    }
}

/// Variable-extent caller header layout (`SVC-14`).
///
/// Implemented for self-describing NT header structs (`PORT_MESSAGE`,
/// `ALPC_MESSAGE_ATTRIBUTES`) whose syscall ABI contract guarantees caller
/// memory extends to `Self::extent(&hdr)` bytes beyond `size_of::<Self>()`.
///
/// # Safety
/// `extent` must match the Windows NT ABI extent guaranteed by the service
/// contract for `Self`.
pub unsafe trait CallerLayout: FromBytes {
    /// Total readable/writable byte extent described by header `hdr`.
    fn extent(hdr: &Self) -> usize;
}

// SAFETY: NT LPC/ALPC service contracts guarantee a `PORT_MESSAGE` buffer
// spans `TotalLength` bytes (`>= size_of::<PORT_MESSAGE>()`).
unsafe impl CallerLayout for nk_ntabi::alpc::PORT_MESSAGE {
    #[inline]
    fn extent(hdr: &Self) -> usize {
        usize::from(hdr.TotalLength)
    }
}

// SAFETY: NT ALPC service contracts guarantee an `ALPC_MESSAGE_ATTRIBUTES`
// buffer spans `nk_ntabi::alpc::alpc_header_size(AllocatedAttributes)` bytes.
unsafe impl CallerLayout for nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES {
    #[inline]
    fn extent(hdr: &Self) -> usize {
        nk_ntabi::alpc::alpc_header_size(hdr.AllocatedAttributes)
    }
}

/// Typed read-only nested pointer field `*const U` (or `*mut U`) inside struct
/// `S`, statically type-checked by [`nested_in!`](crate::nested_in) (`SVC-2`).
pub struct Field<S, U> {
    extract: fn(&S) -> *const U,
}

impl<S, U> Clone for Field<S, U> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S, U> Copy for Field<S, U> {}

impl<S, U> Field<S, U> {
    /// Construct a typed read-only field extractor.
    ///
    /// # Safety
    /// `extract` must project an actual pointer field of `S` whose target
    /// satisfies the caller's `PreviousMode` contract for reading `U`.
    #[inline(always)]
    pub const unsafe fn new(extract: fn(&S) -> *const U) -> Self {
        Self { extract }
    }
}

/// Typed write-only nested pointer field `*mut U` inside struct `S`, statically
/// type-checked by [`nested_out!`](crate::nested_out) (`SVC-2`).
pub struct OutField<S, U> {
    extract: fn(&S) -> *mut U,
}

impl<S, U> Clone for OutField<S, U> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S, U> Copy for OutField<S, U> {}

impl<S, U> OutField<S, U> {
    /// Construct a typed write-only field extractor.
    ///
    /// # Safety
    /// `extract` must project an actual `*mut U` field of `S` whose target
    /// satisfies the caller's `PreviousMode` contract for writing `U`.
    #[inline(always)]
    pub const unsafe fn new(extract: fn(&S) -> *mut U) -> Self {
        Self { extract }
    }
}

/// Typed self-delimited security pointer (`PSID` / `PACL` / `PSECURITY_DESCRIPTOR`)
/// inside struct `S`, statically type-checked by
/// [`nested_self_delimited!`](crate::nested_self_delimited) (`SVC-2`).
pub struct SelfDelimitedField<S> {
    extract: fn(&S) -> *const u8,
}

impl<S> Clone for SelfDelimitedField<S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S> Copy for SelfDelimitedField<S> {}

impl<S> SelfDelimitedField<S> {
    /// Construct a typed self-delimited security pointer field extractor.
    ///
    /// # Safety
    /// `extract` must project an actual `PSID`/`PACL`/`PSECURITY_DESCRIPTOR`
    /// pointer field of `S`.
    #[inline(always)]
    pub const unsafe fn new(extract: fn(&S) -> *const u8) -> Self {
        Self { extract }
    }
}

/// Declare a compile-time type-checked [`Field<S, U>`] for a `*const U` or
/// `*mut U` struct field (`SVC-2`).
#[macro_export]
macro_rules! nested_in {
    ($S:ty, $f:ident : *const $U:ty) => {{
        const _: fn(&$S) -> *const $U = |s| s.$f;
        // SAFETY: statically verified to project `S.$f: *const U` above.
        unsafe { $crate::svc::capture::Field::<$S, $U>::new(|s: &$S| s.$f) }
    }};
    ($S:ty, $f:ident : *mut $U:ty) => {{
        const _: fn(&$S) -> *mut $U = |s| s.$f;
        // SAFETY: statically verified to project `S.$f: *mut U` above.
        unsafe { $crate::svc::capture::Field::<$S, $U>::new(|s: &$S| s.$f.cast_const()) }
    }};
}

/// Declare a compile-time type-checked [`OutField<S, U>`] for a `*mut U` struct
/// field (`SVC-2`).
#[macro_export]
macro_rules! nested_out {
    ($S:ty, $f:ident : *mut $U:ty) => {{
        const _: fn(&$S) -> *mut $U = |s| s.$f;
        // SAFETY: statically verified to project `S.$f: *mut U` above.
        unsafe { $crate::svc::capture::OutField::<$S, $U>::new(|s: &$S| s.$f) }
    }};
}

/// Declare a compile-time type-checked [`SelfDelimitedField<S>`] for a
/// `*mut c_void` / `*const u8` security pointer field (`SVC-2`).
#[macro_export]
macro_rules! nested_self_delimited {
    ($S:ty, $f:ident) => {{
        // SAFETY: statically verified to project security pointer field `S.$f`.
        unsafe { $crate::svc::capture::SelfDelimitedField::<$S>::new(|s: &$S| s.$f.cast::<u8>()) }
    }};
}

/// Pre-declared typed field tokens for standard `nk_ntabi` structures so
/// `#![deny(unsafe_code)]` service modules can project nested caller pointers
/// from a [`Captured<T>`] snapshot with zero `unsafe` (`SVC-2`, `SVC-4`).
pub mod fields {
    use super::{Field, SelfDelimitedField};

    /// `SID_AND_ATTRIBUTES.Sid` (`PSID`).
    pub const SID_AND_ATTRIBUTES_SID: SelfDelimitedField<nk_ntabi::se::SID_AND_ATTRIBUTES> =
        crate::nested_self_delimited!(nk_ntabi::se::SID_AND_ATTRIBUTES, Sid);

    /// `TOKEN_OWNER.Owner` (`PSID`).
    pub const TOKEN_OWNER_SID: SelfDelimitedField<nk_ntabi::se::TOKEN_OWNER> =
        crate::nested_self_delimited!(nk_ntabi::se::TOKEN_OWNER, Owner);

    /// `TOKEN_PRIMARY_GROUP.PrimaryGroup` (`PSID`).
    pub const TOKEN_PRIMARY_GROUP_SID: SelfDelimitedField<nk_ntabi::se::TOKEN_PRIMARY_GROUP> =
        crate::nested_self_delimited!(nk_ntabi::se::TOKEN_PRIMARY_GROUP, PrimaryGroup);

    /// `TOKEN_DEFAULT_DACL.DefaultDacl` (`PACL`).
    pub const TOKEN_DEFAULT_DACL_ACL: SelfDelimitedField<nk_ntabi::se::TOKEN_DEFAULT_DACL> =
        crate::nested_self_delimited!(nk_ntabi::se::TOKEN_DEFAULT_DACL, DefaultDacl);

    /// `ALPC_SECURITY_ATTR.QoS` (`*mut SECURITY_QUALITY_OF_SERVICE`).
    pub const ALPC_SECURITY_ATTR_QOS: Field<
        nk_ntabi::alpc::ALPC_SECURITY_ATTR,
        nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE,
    > = crate::nested_in!(
        nk_ntabi::alpc::ALPC_SECURITY_ATTR,
        QoS: *mut nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE
    );
}

/// A value `T` captured ONCE from caller memory, retaining the caller's
/// [`PreviousMode`] so nested pointers embedded inside `T` are projected
/// directly from this snapshot without a second fetch (`SVC-2`, `SVC-4`, `SVC-5`).
pub struct Captured<T> {
    val: T,
    mode: PreviousMode,
}

impl<T> Captured<T> {
    /// Extract the captured value by move.
    #[inline(always)]
    pub fn into_inner(self) -> T {
        self.val
    }

    /// Project a typed read-only nested pointer field into a scoped [`UserIn<'s, U>`].
    #[inline(always)]
    #[allow(dead_code)]
    pub fn nested_user_in<'s, U>(
        &self,
        field: Field<T, U>,
        rq: &'s Requestor<'s>,
    ) -> UserIn<'s, U> {
        UserIn {
            ptr: (field.extract)(&self.val),
            rq,
        }
    }

    /// Project a typed write-only nested pointer field into a scoped [`UserOut<'s, U>`].
    #[inline(always)]
    #[allow(dead_code)]
    pub fn nested_user_out<'s, U>(
        &self,
        field: OutField<T, U>,
        rq: &'s Requestor<'s>,
    ) -> UserOut<'s, U> {
        UserOut {
            ptr: (field.extract)(&self.val),
            rq,
        }
    }

    /// Project a typed self-delimited security pointer into a scoped [`UserSelfDelimited<'s>`].
    #[inline(always)]
    #[allow(dead_code)]
    pub fn nested_user_self_delimited<'s>(
        &self,
        field: SelfDelimitedField<T>,
        rq: &'s Requestor<'s>,
    ) -> UserSelfDelimited<'s> {
        UserSelfDelimited {
            ptr: (field.extract)(&self.val),
            rq,
        }
    }

    /// Wrap a union-decoded `*mut U` pointer extracted from this snapshot as a scoped [`UserOut<'s, U>`].
    ///
    /// # Safety
    /// `ptr` must originate from a union field of `self` whose tag selects `*mut U`.
    #[inline(always)]
    #[allow(dead_code)]
    pub unsafe fn nested_user_out_union<'s, U>(
        &self,
        ptr: *mut U,
        rq: &'s Requestor<'s>,
    ) -> UserOut<'s, U> {
        UserOut { ptr, rq }
    }

    /// Wrap a tagged/counted nested input buffer pointer extracted from this snapshot as a scoped [`UserInBuf<'s>`].
    ///
    /// # Safety
    /// `ptr` and `len` must originate from fields of `self` per its NT layout contract.
    #[inline(always)]
    #[allow(dead_code)]
    pub unsafe fn nested_user_in_buf<'s>(
        &self,
        ptr: *const u8,
        len: usize,
        rq: &'s Requestor<'s>,
    ) -> UserInBuf<'s> {
        UserInBuf {
            ptr,
            len: Ok(len),
            rq,
        }
    }

    /// Project a typed read-only nested pointer field from this snapshot into a
    /// [`CallerIn<U>`] without re-reading caller memory (`SVC-2`, `SVC-4`).
    #[inline(always)]
    pub fn nested_in<U>(&self, field: Field<T, U>) -> CallerIn<U> {
        CallerIn {
            ptr: (field.extract)(&self.val),
            mode: self.mode.as_i8(),
        }
    }

    /// Project a typed write-only nested pointer field from this snapshot into a
    /// [`CallerOut<U>`] without re-reading caller memory (`SVC-2`, `SVC-4`).
    #[inline(always)]
    pub fn nested_out<U>(&self, field: OutField<T, U>) -> CallerOut<U> {
        CallerOut {
            ptr: (field.extract)(&self.val),
            mode: self.mode.as_i8(),
        }
    }

    /// Project a typed self-delimited security pointer (`PSID`/`PACL`/`PSD`)
    /// from this snapshot into a [`CallerSelfDelimited`] (`SVC-2`, `SVC-4`).
    #[inline(always)]
    pub fn nested_self_delimited(&self, field: SelfDelimitedField<T>) -> CallerSelfDelimited {
        CallerSelfDelimited {
            ptr: (field.extract)(&self.val),
            mode: self.mode.as_i8(),
        }
    }

    /// Wrap a union-decoded `*const U` pointer extracted from this snapshot as
    /// a [`CallerIn<U>`] (`SVC-2`, `SVC-4`).
    ///
    /// # Safety
    /// `ptr` must come from a matched tagged-union field of `self` whose
    /// `KernelMode` contract guarantees readability for `U`.
    #[inline(always)]
    pub unsafe fn nested_in_union<U>(&self, ptr: *const U) -> CallerIn<U> {
        CallerIn {
            ptr,
            mode: self.mode.as_i8(),
        }
    }

    /// Wrap a pointer + length pair extracted from this single snapshot as a
    /// [`CallerInBuf`] (`SVC-4`).
    ///
    /// # Safety
    /// Both `ptr` and `len` must come from this snapshot `self` (matched union
    /// tag or counted-buffer fields) so for `KernelMode`, `[ptr, ptr + len)` is
    /// readable per the service contract.
    #[inline(always)]
    pub unsafe fn nested_in_buf(&self, ptr: *const u8, len: usize) -> CallerInBuf {
        CallerInBuf {
            ptr,
            len: Ok(if ptr.is_null() { 0 } else { len }),
            mode: self.mode.as_i8(),
        }
    }
}

impl<T> core::ops::Deref for Captured<T> {
    type Target = T;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.val
    }
}

/// A deferred user-mode output pointer bound to its owning process (`SVC-13`).
///
/// Created via [`CallerOut::defer`] for asynchronous user-mode completion paths
/// (such as `NtNotifyChangeKey`); holds an [`ObRef<Process>`] so the target
/// address space remains valid until completion attaches and fault-copies.
pub struct DeferredUserOut<T> {
    va: usize,
    process: crate::ob::object::ObRef<crate::ps::process::Process>,
    _marker: PhantomData<T>,
}

// SAFETY: `va` is a user-mode virtual address in `process`, accessed only via
// fault-protected `mm::user::copy` after attaching to `process`; `ObRef<Process>`
// is `Send + Sync`.
unsafe impl<T> Send for DeferredUserOut<T> {}
// SAFETY: as above; completion consumes `self` by value.
unsafe impl<T> Sync for DeferredUserOut<T> {}

impl DeferredUserOut<IO_STATUS_BLOCK> {
    /// Attach to the owning process (if not already current) and fault-copy
    /// `iosb` with zeroed inter-field padding to the deferred user address.
    pub fn complete_iosb(self, iosb: IO_STATUS_BLOCK) -> Result<(), NTSTATUS> {
        let ptr = core::ptr::with_exposed_provenance_mut::<IO_STATUS_BLOCK>(self.va);
        let proc_ptr = self.process.as_ptr();
        if crate::ps::process::PsGetCurrentProcess() == proc_ptr {
            // SAFETY: `ptr` is a user VA; `write_iosb` probes and fault-copies for `USER_MODE`.
            unsafe { write_iosb(ptr, iosb, nk_ntabi::io::USER_MODE) }
        } else {
            // SAFETY: `self.process` holds a live `ObRef<Process>`.
            unsafe {
                crate::ps::process::with_attached_process_ptr(proc_ptr, || {
                    // SAFETY: attached to owning process; `write_iosb` probes/fault-copies.
                    write_iosb(ptr, iosb, nk_ntabi::io::USER_MODE)
                })
            }
        }
    }
}

/// Typed read-only pointer into caller memory, bound to the `PreviousMode` of
/// the system service call.
///
/// Constructed at the `register_services!` boundary thunk (`FromRawParam`);
/// safe service implementations read through [`Self::read`] or [`Self::capture`]
/// without repeating `PreviousMode` checks or raw-pointer safety contracts.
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
    /// For `KernelMode`, `ptr` must be null or valid for reading `T` (and
    /// `T::extent(&hdr)` bytes when `T: CallerLayout`, `SVC-14`), and any
    /// nested caller pointers embedded inside `T` must satisfy their
    /// corresponding `KernelMode` contracts.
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
}

impl<T: FromBytes> CallerIn<T> {
    /// Fault-protected capture of `T` into a [`Captured<T>`] snapshot carrying
    /// the caller's `PreviousMode` for single-fetch nested pointer projections.
    #[inline]
    pub fn capture(self) -> Result<Captured<T>, NTSTATUS> {
        let val = self.read()?;
        Ok(Captured {
            val,
            mode: PreviousMode::from_raw(self.mode),
        })
    }

    /// Fault-protected read of `T` from caller memory.
    #[inline]
    pub fn read(self) -> Result<T, NTSTATUS> {
        // SAFETY: `CallerIn` invariant guarantees kernel pointers are valid and
        // `capture::read` rejects null in every mode and probes/fault-copies user pointers.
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

impl CallerIn<nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES> {
    /// Read the `ALPC_MESSAGE_ATTRIBUTES` header and open a length-bounded
    /// `CallerInBuf` covering its allocated attributes.
    #[inline]
    pub fn open_attr_buf(
        self,
    ) -> Result<(nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES, CallerInBuf), NTSTATUS> {
        let hdr = self.read()?;
        let total = <nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES as CallerLayout>::extent(&hdr);
        Ok((
            hdr,
            CallerInBuf {
                ptr: self.ptr.cast(),
                len: Ok(total),
                mode: self.mode,
            },
        ))
    }
}

impl CallerIn<nk_ntabi::alpc::PORT_MESSAGE> {
    /// Read a `PORT_MESSAGE` header and its inline trailing payload (bounded
    /// by `TotalLength`, `DataLength`, and `max_data`).
    #[inline]
    pub fn read_with_payload(
        self,
        max_data: usize,
    ) -> Result<(nk_ntabi::alpc::PORT_MESSAGE, Vec<u8>), NTSTATUS> {
        let hdr = self.read()?;
        let data_len = usize::from(hdr.DataLength);
        let total_len = usize::from(hdr.TotalLength);
        if total_len < size_of::<nk_ntabi::alpc::PORT_MESSAGE>() || data_len > max_data {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let payload = if data_len > 0 {
            let Some(end) = size_of::<nk_ntabi::alpc::PORT_MESSAGE>().checked_add(data_len) else {
                return Err(STATUS_INVALID_PARAMETER);
            };
            if end > total_len {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let buf = CallerInBuf {
                ptr: self.ptr.cast(),
                len: Ok(total_len),
                mode: self.mode,
            };
            buf.offset(size_of::<nk_ntabi::alpc::PORT_MESSAGE>())?
                .capture_bytes(data_len)?
        } else {
            Vec::new()
        };
        Ok((hdr, payload))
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

    /// View this output pointer as a length-bounded untyped byte buffer
    /// (`size_of::<T>()` bytes, or 0 if null) with the same `PreviousMode`.
    #[inline(always)]
    pub fn as_out_buf(self) -> CallerOutBuf {
        CallerOutBuf {
            ptr: self.ptr.cast(),
            len: Ok(if self.ptr.is_null() {
                0
            } else {
                size_of::<T>()
            }),
            mode: self.mode,
        }
    }

    /// Probe `[self, self + size_of::<T>())` for writing with alignment `align`.
    #[inline]
    pub fn probe_read(self, align: usize) -> Result<(), NTSTATUS> {
        probe_read(self.ptr.addr(), size_of::<T>(), align, self.mode)
    }

    #[inline]
    pub fn probe_write(self, align: usize) -> Result<(), NTSTATUS> {
        probe_write(self.ptr.addr(), size_of::<T>(), align, self.mode)
    }

    /// Defer a non-null `UserMode` output pointer for asynchronous completion
    /// against `process` (`SVC-13`). Returns `None` for null or `KernelMode`.
    #[inline]
    pub fn defer(
        self,
        process: crate::ob::object::ObRef<crate::ps::process::Process>,
    ) -> Option<DeferredUserOut<T>> {
        if !is_user(self.mode) || self.ptr.is_null() {
            return None;
        }
        Some(DeferredUserOut {
            va: self.ptr.expose_provenance(),
            process,
            _marker: PhantomData,
        })
    }
}

impl<T: IntoBytes> CallerOut<T> {
    /// Fault-protected write of `value` to caller memory.
    #[inline]
    pub fn write(self, value: T) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerOut` invariant guarantees kernel pointers are valid
        // and `capture::write` rejects null in every mode and probes/fault-copies user pointers.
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
        // SAFETY: `CallerOut` invariant for kernel; `capture::write_iosb` rejects
        // null and probes/fault-copies for user.
        unsafe { write_iosb(self.ptr, iosb, self.mode) }
    }
}

impl CallerOut<nk_ntabi::alpc::PORT_MESSAGE> {
    /// Write a `PORT_MESSAGE` header followed by `payload` bytes, checking
    /// that `hdr.TotalLength` covers `size_of::<PORT_MESSAGE>() + payload.len()`.
    #[inline]
    pub fn write_with_payload(
        self,
        hdr: nk_ntabi::alpc::PORT_MESSAGE,
        payload: &[u8],
    ) -> Result<(), NTSTATUS> {
        let Some(needed) = size_of::<nk_ntabi::alpc::PORT_MESSAGE>().checked_add(payload.len())
        else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        if usize::from(hdr.TotalLength) < needed {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        self.write(hdr)?;
        if !payload.is_empty() {
            let buf = CallerOutBuf {
                ptr: self.ptr.cast(),
                len: Ok(needed),
                mode: self.mode,
            };
            buf.offset(size_of::<nk_ntabi::alpc::PORT_MESSAGE>())?
                .copy_from_slice(payload)?;
        }
        Ok(())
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
    /// the caller structure rooted at `T`, and any nested caller pointers
    /// embedded inside `T` must satisfy their corresponding `KernelMode` contracts.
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

    /// Fault-protected write of `U` at `byte_offset` bytes inside `T`
    /// (bounds-checked against `size_of::<T>()` in every mode).
    #[inline]
    pub fn write_at<U: IntoBytes>(self, byte_offset: usize, value: U) -> Result<(), NTSTATUS> {
        self.as_out().as_out_buf().write_at(byte_offset, value)
    }
}

impl<T: FromBytes> CallerInOut<T> {
    /// Fault-protected capture of `T` into a [`Captured<T>`] snapshot carrying
    /// the caller's `PreviousMode` for single-fetch nested pointer projections.
    #[inline]
    pub fn capture(self) -> Result<Captured<T>, NTSTATUS> {
        let val = self.read()?;
        Ok(Captured {
            val,
            mode: PreviousMode::from_raw(self.mode),
        })
    }

    /// Fault-protected read of `T` from caller memory.
    #[inline]
    pub fn read(self) -> Result<T, NTSTATUS> {
        // SAFETY: `CallerInOut` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { read(self.ptr, self.mode) }
    }
}

impl<T: IntoBytes> CallerInOut<T> {
    /// Fault-protected write of `value` to caller memory.
    #[inline]
    pub fn write(self, value: T) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerInOut` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { write(self.ptr, value, self.mode) }
    }
}

impl CallerInOut<UNICODE_STRING> {
    /// Read the caller's `UNICODE_STRING` header and open a length-bounded
    /// [`CallerOutBuf`] covering `(Buffer, MaximumLength)`.
    #[inline]
    pub fn open_target_buf(self) -> Result<(UNICODE_STRING, CallerOutBuf), NTSTATUS> {
        let us = self.read()?;
        let buf = CallerOutBuf {
            ptr: us.Buffer.cast::<u8>(),
            len: Ok(if us.Buffer.is_null() {
                0
            } else {
                usize::from(us.MaximumLength)
            }),
            mode: self.mode,
        };
        Ok((us, buf))
    }

    /// Fault-protected write of a `UNICODE_STRING`, zeroing its 4-byte
    /// inter-field padding so uninitialized stack bytes never reach user mode.
    #[inline]
    pub fn write_unicode_string(self, value: UNICODE_STRING) -> Result<(), NTSTATUS> {
        // SAFETY: `CallerInOut` invariant for kernel; `capture::write_unicode_string`
        // rejects null and probes/fault-copies for user.
        unsafe { write_unicode_string(self.ptr, value, self.mode) }
    }
}

impl CallerInOut<nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES> {
    /// Read the `ALPC_MESSAGE_ATTRIBUTES` header and open a length-bounded
    /// `CallerInOutBuf` covering its allocated attributes.
    #[inline]
    pub fn open_attr_buf(
        self,
    ) -> Result<(nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES, CallerInOutBuf), NTSTATUS> {
        let hdr = self.read()?;
        let total = <nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES as CallerLayout>::extent(&hdr);
        Ok((
            hdr,
            CallerInOutBuf {
                ptr: self.ptr.cast(),
                len: Ok(total),
                mode: self.mode,
            },
        ))
    }
}

/// Caller pointer to a self-delimiting Windows security structure (`SID`,
/// `ACL`, or `SECURITY_DESCRIPTOR`), bound to `PreviousMode`.
///
/// Separate from [`CallerInBuf`] so a length-bounded byte buffer (such as a
/// 4-byte `CallerIn<u32>::as_in_buf()`) can never be re-read past its length
/// as an unbounded SID/ACL/SD. Only the `register_services!` boundary thunk,
/// [`CapturedObjectAttributes::security_descriptor_buf`], and
/// [`CallerInBuf::read_ptr_at`] can produce one.
#[derive(Clone, Copy)]
pub struct CallerSelfDelimited {
    ptr: *const u8,
    mode: i8,
}

impl CallerSelfDelimited {
    /// Wrap a raw caller self-delimiting security pointer with its `PreviousMode`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or point to a valid self-delimiting
    /// Windows security structure (`SID`, `ACL`, or `SECURITY_DESCRIPTOR`).
    #[inline(always)]
    pub unsafe fn new(ptr: *const u8, mode: i8) -> Self {
        Self { ptr, mode }
    }

    #[inline(always)]
    pub fn is_null(self) -> bool {
        self.ptr.is_null()
    }

    /// Capture a binary Windows SID from this caller pointer via `se::capture_sid`.
    #[inline]
    pub fn capture_sid(self) -> Result<Vec<u8>, NTSTATUS> {
        // SAFETY: `CallerSelfDelimited` invariant for kernel; `se::capture_sid` rejects null and probes/copies/validates for user.
        unsafe { crate::se::capture_sid(self.ptr, self.mode) }
    }

    /// Capture an `ACL` from this caller pointer via `se::capture_acl`.
    #[inline]
    pub fn capture_acl(self) -> Result<Vec<u8>, NTSTATUS> {
        // SAFETY: `CallerSelfDelimited` invariant for kernel; `se::capture_acl` rejects null and probes/copies/validates for user.
        unsafe { crate::se::capture_acl(self.ptr, self.mode) }
    }
}

/// Length-bounded read-only byte buffer in caller memory, bound to `PreviousMode`.
#[derive(Clone, Copy)]
pub struct CallerInBuf {
    ptr: *const u8,
    len: Result<usize, NTSTATUS>,
    mode: i8,
}

impl CallerInBuf {
    /// Wrap a raw caller read-only buffer pointer and byte length with its `PreviousMode`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or readable for `len` bytes, and
    /// any nested caller pointers embedded inside `[ptr, ptr + len)` must
    /// satisfy their corresponding `KernelMode` contracts.
    #[inline(always)]
    pub unsafe fn new(ptr: *const u8, len: usize, mode: i8) -> Self {
        Self {
            ptr,
            len: Ok(if ptr.is_null() { 0 } else { len }),
            mode,
        }
    }

    /// Wrap a raw caller read-only buffer pointer with a fallibly resolved
    /// byte length (`Err(st)` is deferred and reported on buffer access).
    ///
    /// # Safety
    /// For `KernelMode`, if `len` is `Ok(n)`, `ptr` must be null or readable
    /// for `n` bytes, and embedded pointers must satisfy their `KernelMode` contracts.
    #[inline(always)]
    pub unsafe fn new_result(ptr: *const u8, len: Result<usize, NTSTATUS>, mode: i8) -> Self {
        Self {
            ptr,
            len: if ptr.is_null() {
                Ok(len.unwrap_or(0))
            } else {
                len
            },
            mode,
        }
    }

    /// Construct a null (0-byte) `CallerInBuf` for `mode`.
    #[inline(always)]
    pub const fn null(mode: i8) -> Self {
        Self {
            ptr: core::ptr::null(),
            len: Ok(0),
            mode,
        }
    }

    #[inline(always)]
    pub fn is_null(self) -> bool {
        self.ptr.is_null()
    }

    /// Resolved byte length of this buffer, or any deferred length-capture fault.
    #[inline(always)]
    pub fn len_checked(self) -> Result<usize, NTSTATUS> {
        self.len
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

    /// Copy `len` bytes from caller memory into a freshly allocated `Vec<u8>`
    /// (bounds-checked against `self.len_checked()` in every mode).
    #[inline]
    pub fn capture_bytes(self, len: usize) -> Result<Vec<u8>, NTSTATUS> {
        let avail = self.len?;
        if len == 0 {
            return Ok(Vec::new());
        }
        if self.ptr.is_null() || len > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: `CallerInBuf` bounds `[ptr, ptr + avail)` for kernel; probed/fault-copied for user.
        unsafe { capture_bytes(self.ptr, len, self.mode) }
    }

    /// Copy bytes from caller memory into `dst` (bounds-checked against `self.len_checked()`).
    #[inline]
    pub fn copy_to_slice(self, dst: &mut [u8]) -> Result<(), NTSTATUS> {
        let avail = self.len?;
        if dst.is_empty() {
            return Ok(());
        }
        if self.ptr.is_null() || dst.len() > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: `CallerInBuf` bounds `[ptr, ptr + avail)` for kernel; probed/fault-copied for user.
        unsafe { copy_from_caller(dst, self.ptr, self.mode) }
    }

    /// Return a `CallerInBuf` shifted forward by `byte_offset` bytes,
    /// shrinking `len` accordingly. Rejects offsets past `self.len_checked()`.
    #[inline]
    pub fn offset(self, byte_offset: usize) -> Result<Self, NTSTATUS> {
        let avail = self.len?;
        if byte_offset > avail || (byte_offset > 0 && self.ptr.is_null()) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        Ok(Self {
            ptr: self.ptr.wrapping_add(byte_offset),
            len: Ok(avail - byte_offset),
            mode: self.mode,
        })
    }

    /// Wrap a pointer + length pair extracted from a snapshot of this buffer
    /// (e.g. a captured byte slice of `WMI_LOGGER_INFO` or `EVENT_DATA_DESCRIPTOR`)
    /// as a [`CallerInBuf`] bound to the same `PreviousMode` (`SVC-4`).
    ///
    /// # Safety
    /// Both `ptr` and `len` must come from the same snapshot read out of `self`
    /// so for `KernelMode`, `[ptr, ptr + len)` is readable per the service contract.
    #[inline]
    pub unsafe fn nested_in_buf_from_snapshot(self, ptr: *const u8, len: usize) -> CallerInBuf {
        CallerInBuf {
            ptr,
            len: Ok(if ptr.is_null() { 0 } else { len }),
            mode: self.mode,
        }
    }

    /// Capture a `UNICODE_STRING` stored at offset 0 of this buffer (requires
    /// `self.len_checked()? >= size_of::<UNICODE_STRING>()` when non-null).
    #[inline]
    pub fn capture_unicode_string(self) -> Result<Vec<u16>, NTSTATUS> {
        let avail = self.len?;
        if self.ptr.is_null() {
            return Ok(Vec::new());
        }
        if avail < size_of::<UNICODE_STRING>() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: `avail >= size_of::<UNICODE_STRING>()` verified above.
        unsafe { capture_unicode_string(self.ptr.cast(), self.mode) }
    }

    /// Probe `[self, self + len)` for reading with alignment `align`.
    #[inline]
    pub fn probe_read(self, len: usize, align: usize) -> Result<(), NTSTATUS> {
        let avail = self.len?;
        if len > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        probe_read(self.ptr.addr(), len, align, self.mode)
    }

    /// Fault-protected read of `T` at offset 0 (bounds-checked against `self.len_checked()`).
    #[inline]
    pub fn read<T: FromBytes>(self) -> Result<T, NTSTATUS> {
        self.read_at(0)
    }

    /// Fault-protected read of `T` at `byte_offset` bytes from the base pointer
    /// (bounds-checked against `self.len_checked()` in every mode).
    #[inline]
    pub fn read_at<T: FromBytes>(self, byte_offset: usize) -> Result<T, NTSTATUS> {
        let avail = self.len?;
        if self.ptr.is_null() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let Some(end) = byte_offset.checked_add(size_of::<T>()) else {
            return Err(STATUS_ACCESS_VIOLATION);
        };
        if end > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let p = self.ptr.wrapping_add(byte_offset).cast::<T>();
        // SAFETY: `[byte_offset, end)` is within `[0, avail)` and `ptr` is non-null.
        unsafe { read(p, self.mode) }
    }

    /// Fault-protected capture of `T` at offset 0 into a [`Captured<T>`]
    /// snapshot (`SVC-2`, `SVC-4`).
    #[inline]
    pub fn capture<T: FromBytes>(self) -> Result<Captured<T>, NTSTATUS> {
        self.capture_at(0)
    }

    /// Fault-protected capture of `T` at `byte_offset` into a [`Captured<T>`]
    /// snapshot (`SVC-2`, `SVC-4`).
    #[inline]
    pub fn capture_at<T: FromBytes>(self, byte_offset: usize) -> Result<Captured<T>, NTSTATUS> {
        let val = self.read_at::<T>(byte_offset)?;
        Ok(Captured {
            val,
            mode: PreviousMode::from_raw(self.mode),
        })
    }
}

/// Length-bounded write-only byte buffer in caller memory, bound to `PreviousMode`.
#[derive(Clone, Copy)]
pub struct CallerOutBuf {
    ptr: *mut u8,
    len: Result<usize, NTSTATUS>,
    mode: i8,
}

impl CallerOutBuf {
    /// Wrap a raw caller write-only buffer pointer with a fallibly resolved
    /// byte length (`Err(st)` is deferred and reported on buffer access).
    ///
    /// # Safety
    /// For `KernelMode`, if `len` is `Ok(n)`, `ptr` must be null or writable for `n` bytes.
    #[inline(always)]
    pub unsafe fn new_result(ptr: *mut u8, len: Result<usize, NTSTATUS>, mode: i8) -> Self {
        Self {
            ptr,
            len: if ptr.is_null() {
                Ok(len.unwrap_or(0))
            } else {
                len
            },
            mode,
        }
    }

    #[inline(always)]
    pub fn is_null(self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn len_checked(self) -> Result<usize, NTSTATUS> {
        self.len
    }

    #[inline(always)]
    pub fn mode(self) -> i8 {
        self.mode
    }

    #[inline(always)]
    pub fn as_raw_mut(self) -> *mut u8 {
        self.ptr
    }

    #[inline(always)]
    pub fn addr(self) -> usize {
        self.ptr.addr()
    }

    /// Fault-protected write of `T` at offset 0 (bounds-checked against `self.len`).
    #[inline]
    pub fn write<T: IntoBytes>(self, value: T) -> Result<(), NTSTATUS> {
        self.write_at(0, value)
    }

    /// Fault-protected write of `T` at `byte_offset` bytes from the base pointer
    /// (bounds-checked against `self.len` in every mode).
    #[inline]
    pub fn write_at<T: IntoBytes>(self, byte_offset: usize, value: T) -> Result<(), NTSTATUS> {
        let avail = self.len?;
        if self.ptr.is_null() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let Some(end) = byte_offset.checked_add(size_of::<T>()) else {
            return Err(STATUS_ACCESS_VIOLATION);
        };
        if end > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let p = self.ptr.wrapping_add(byte_offset).cast::<T>();
        // SAFETY: `[byte_offset, end)` is within `[0, avail)` and `ptr` is non-null.
        unsafe { write(p, value, self.mode) }
    }

    /// Fault-protected copy of `src` into caller memory (bounds-checked against `self.len`).
    #[inline]
    pub fn copy_from_slice(self, src: &[u8]) -> Result<(), NTSTATUS> {
        let avail = self.len?;
        if src.is_empty() {
            return Ok(());
        }
        if self.ptr.is_null() || src.len() > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: `CallerOutBuf` bounds `[ptr, ptr + avail)` for kernel; probed/fault-copied for user.
        unsafe { copy_to_caller(self.ptr, src, self.mode) }
    }

    /// Return a `CallerOutBuf` shifted forward by `byte_offset` bytes,
    /// shrinking `len` accordingly. Rejects offsets past `self.len`.
    #[inline]
    pub fn offset(self, byte_offset: usize) -> Result<Self, NTSTATUS> {
        let avail = self.len?;
        if byte_offset > avail || (byte_offset > 0 && self.ptr.is_null()) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        Ok(Self {
            ptr: self.ptr.wrapping_add(byte_offset),
            len: Ok(avail - byte_offset),
            mode: self.mode,
        })
    }
}

/// Length-bounded read-write byte buffer in caller memory, bound to `PreviousMode`.
#[derive(Clone, Copy)]
pub struct CallerInOutBuf {
    ptr: *mut u8,
    len: Result<usize, NTSTATUS>,
    mode: i8,
}

impl CallerInOutBuf {
    /// Wrap a raw caller read-write buffer pointer with a fallibly resolved
    /// byte length (`Err(st)` is deferred and reported on buffer access).
    ///
    /// # Safety
    /// For `KernelMode`, if `len` is `Ok(n)`, `ptr` must be null or readable
    /// and writable for `n` bytes, and embedded pointers must satisfy their
    /// `KernelMode` contracts.
    #[inline(always)]
    pub unsafe fn new_result(ptr: *mut u8, len: Result<usize, NTSTATUS>, mode: i8) -> Self {
        Self {
            ptr,
            len: if ptr.is_null() {
                Ok(len.unwrap_or(0))
            } else {
                len
            },
            mode,
        }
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
            len: self.len,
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
        let avail = self.len?;
        if self.ptr.is_null() || avail < size_of::<UNICODE_STRING>() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: `avail >= size_of::<UNICODE_STRING>()` verified above.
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
        self.as_in_buf().capture_unicode_string()
    }

    /// View this buffer as a write-only [`CallerOutBuf`].
    #[inline(always)]
    pub fn as_out_buf(self) -> CallerOutBuf {
        CallerOutBuf {
            ptr: self.ptr,
            len: self.len,
            mode: self.mode,
        }
    }

    /// Fault-protected read of `T` at offset 0.
    #[inline]
    pub fn read<T: FromBytes>(self) -> Result<T, NTSTATUS> {
        self.as_in_buf().read()
    }

    /// Fault-protected write of `T` at offset 0.
    #[inline]
    pub fn write<T: IntoBytes>(self, value: T) -> Result<(), NTSTATUS> {
        self.as_out_buf().write(value)
    }

    /// Fault-protected read of `T` at `byte_offset` bytes from the base pointer.
    #[inline]
    pub fn read_at<T: FromBytes>(self, byte_offset: usize) -> Result<T, NTSTATUS> {
        self.as_in_buf().read_at(byte_offset)
    }

    /// Fault-protected write of `T` at `byte_offset` bytes from the base pointer.
    #[inline]
    pub fn write_at<T: IntoBytes>(self, byte_offset: usize, value: T) -> Result<(), NTSTATUS> {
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

// ---- Scoped, non-Copy consuming User*<'s> handles (SVC-5, SVC-6, SVC-15) ----

/// Scoped, non-`Copy`, single-fetch read-only caller pointer tied to a syscall
/// [`Requestor`] lifetime (`SVC-6`, `SVC-15`).
///
/// Every read method consumes `self`, preventing double-fetch TOCTOU bugs at
/// compile time, and the `'s` borrow of [`Requestor`] prevents the handle from
/// escaping the syscall frame.
pub struct UserIn<'s, T> {
    ptr: *const T,
    rq: &'s Requestor<'s>,
}

#[allow(dead_code)] // Fully consumed by the end of the Step 3 syscall migration.
impl<'s, T> UserIn<'s, T> {
    /// Wrap a raw caller input pointer bound to `rq`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for reading `T` (and any
    /// nested pointers inside `T` must satisfy their `KernelMode` contracts).
    #[inline(always)]
    pub unsafe fn new(ptr: *const T, rq: &'s Requestor<'s>) -> Self {
        Self { ptr, rq }
    }

    /// Construct a null `UserIn<'s, T>` bound to `rq`.
    #[inline(always)]
    pub const fn null(rq: &'s Requestor<'s>) -> Self {
        Self {
            ptr: core::ptr::null(),
            rq,
        }
    }

    #[inline(always)]
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn addr(&self) -> usize {
        self.ptr.addr()
    }

    /// Probe `[self, self + size_of::<T>())` for reading with alignment `align`.
    #[inline]
    pub fn probe_read(&self, align: usize) -> Result<(), NTSTATUS> {
        if self.ptr.is_null() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        probe_read(self.ptr.addr(), size_of::<T>(), align, self.rq.raw_mode())
    }
}

#[allow(dead_code)]
impl<'s, T: FromBytes> UserIn<'s, T> {
    /// Consuming single-fetch read of `T` from caller memory.
    #[inline]
    pub fn read(self) -> Result<T, NTSTATUS> {
        // SAFETY: `UserIn` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { read(self.ptr, self.rq.raw_mode()) }
    }

    /// Consuming single-fetch read of an optional `T` (`Ok(None)` when null).
    #[inline]
    pub fn read_opt(self) -> Result<Option<T>, NTSTATUS> {
        if self.ptr.is_null() {
            Ok(None)
        } else {
            self.read().map(Some)
        }
    }

    /// Consuming single-fetch capture of `T` into a [`Captured<T>`] snapshot
    /// for typed nested-pointer projections (`nested!`).
    #[inline]
    pub fn capture(self) -> Result<Captured<T>, NTSTATUS> {
        let mode = self.rq.mode();
        let val = self.read()?;
        Ok(Captured { val, mode })
    }

    /// Consuming single-fetch optional capture into [`Captured<T>`].
    #[inline]
    pub fn capture_opt(self) -> Result<Option<Captured<T>>, NTSTATUS> {
        if self.ptr.is_null() {
            Ok(None)
        } else {
            self.capture().map(Some)
        }
    }
}

#[allow(dead_code)]
impl<'s> UserIn<'s, UNICODE_STRING> {
    /// Consuming capture of a caller `UNICODE_STRING` into owned UTF-16 code units.
    #[inline]
    pub fn capture_unicode_string(self) -> Result<Vec<u16>, NTSTATUS> {
        // SAFETY: `UserIn` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { capture_unicode_string(self.ptr, self.rq.raw_mode()) }
    }

    /// Consuming capture of an optional `UNICODE_STRING` (`Ok(None)` when null).
    #[inline]
    pub fn capture_unicode_string_opt(self) -> Result<Option<Vec<u16>>, NTSTATUS> {
        if self.ptr.is_null() {
            Ok(None)
        } else {
            self.capture_unicode_string().map(Some)
        }
    }
}

#[allow(dead_code)]
impl<'s> UserIn<'s, OBJECT_ATTRIBUTES> {
    /// Consuming capture of an optional `OBJECT_ATTRIBUTES` into owned kernel storage.
    #[inline]
    pub fn capture_oa(self) -> Result<Option<CapturedObjectAttributes>, NTSTATUS> {
        // SAFETY: `UserIn` invariant for kernel; probes/fault-copies for user.
        unsafe { capture_object_attributes(self.ptr, self.rq.raw_mode()) }
    }
}

#[allow(dead_code)]
impl<'s> UserIn<'s, nk_ntabi::alpc::PORT_MESSAGE> {
    /// Consuming single-fetch capture of a caller `PORT_MESSAGE` header plus its
    /// trailing payload bytes (`DataLength` clamped to `max_data`).
    #[inline]
    pub fn capture_port_message(
        self,
        max_data: usize,
    ) -> Result<(nk_ntabi::alpc::PORT_MESSAGE, Vec<u8>), NTSTATUS> {
        let mode = self.rq.raw_mode();
        let ptr = self.ptr;
        let hdr = self.read()?;
        let data_len = usize::from(hdr.DataLength).min(max_data);
        let payload = if data_len > 0 {
            let p = ptr
                .cast::<u8>()
                .wrapping_add(size_of::<nk_ntabi::alpc::PORT_MESSAGE>());
            // SAFETY: caller supplied a `PORT_MESSAGE` followed by `DataLength` bytes.
            unsafe { capture_bytes(p, data_len, mode) }?
        } else {
            Vec::new()
        };
        Ok((hdr, payload))
    }
}

#[allow(dead_code)]
impl<'s> UserIn<'s, nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES> {
    /// Consuming single-fetch of an `ALPC_MESSAGE_ATTRIBUTES` header returning a
    /// length-bounded `UserInBuf<'s>` covering its allocated attributes.
    #[inline]
    pub fn open_attr_buf(
        self,
    ) -> Result<(nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES, UserInBuf<'s>), NTSTATUS> {
        let rq = self.rq;
        let ptr = self.ptr;
        let hdr = self.read()?;
        let total = <nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES as CallerLayout>::extent(&hdr);
        Ok((
            hdr,
            UserInBuf {
                ptr: ptr.cast(),
                len: Ok(total),
                rq,
            },
        ))
    }
}

/// Scoped, non-`Copy` write-only caller pointer tied to a syscall [`Requestor`]
/// lifetime (`SVC-6`, `SVC-15`).
pub struct UserOut<'s, T> {
    ptr: *mut T,
    rq: &'s Requestor<'s>,
}

#[allow(dead_code)]
impl<'s, T> UserOut<'s, T> {
    /// Wrap a raw caller output pointer bound to `rq`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for writing `T`.
    #[inline(always)]
    pub unsafe fn new(ptr: *mut T, rq: &'s Requestor<'s>) -> Self {
        Self { ptr, rq }
    }

    /// Construct a null `UserOut<'s, T>` bound to `rq`.
    #[inline(always)]
    pub const fn null(rq: &'s Requestor<'s>) -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            rq,
        }
    }

    #[inline(always)]
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn addr(&self) -> usize {
        self.ptr.addr()
    }

    /// Probe `[self, self + size_of::<T>())` for writing with alignment `align`.
    #[inline]
    pub fn probe_write(&self, align: usize) -> Result<(), NTSTATUS> {
        if self.ptr.is_null() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        probe_write(self.ptr.addr(), size_of::<T>(), align, self.rq.raw_mode())
    }

    /// Probe `[self, self + size_of::<T>())` for reading with alignment `align`.
    #[inline]
    pub fn probe_read(&self, align: usize) -> Result<(), NTSTATUS> {
        if self.ptr.is_null() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        probe_read(self.ptr.addr(), size_of::<T>(), align, self.rq.raw_mode())
    }

    /// Convert into a length-bounded [`UserOutBuf<'s>`] covering `size_of::<T>()` bytes.
    #[inline(always)]
    pub fn into_out_buf(self) -> UserOutBuf<'s> {
        UserOutBuf {
            ptr: self.ptr.cast(),
            len: Ok(if self.ptr.is_null() {
                0
            } else {
                size_of::<T>()
            }),
            rq: self.rq,
        }
    }
}

#[allow(dead_code)]
impl<'s, T: IntoBytes> UserOut<'s, T> {
    /// Consuming fault-protected write of `value` to caller memory.
    #[inline]
    pub fn write(self, value: T) -> Result<(), NTSTATUS> {
        // SAFETY: `UserOut` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { write(self.ptr, value, self.rq.raw_mode()) }
    }

    /// Consuming fault-protected write if non-null (`Ok(())` when null).
    #[inline]
    pub fn write_opt(self, value: T) -> Result<(), NTSTATUS> {
        if self.ptr.is_null() {
            Ok(())
        } else {
            self.write(value)
        }
    }

    /// Non-consuming write for error-recovery/multi-branch paths where the same
    /// output slot may be populated on only one path.
    #[inline]
    pub fn write_mut(&mut self, value: T) -> Result<(), NTSTATUS> {
        // SAFETY: `UserOut` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { write(self.ptr, value, self.rq.raw_mode()) }
    }

    /// Non-consuming optional write (`Ok(())` when null).
    #[inline]
    pub fn write_opt_mut(&mut self, value: T) -> Result<(), NTSTATUS> {
        if self.ptr.is_null() {
            Ok(())
        } else {
            self.write_mut(value)
        }
    }

    /// Promote this output slot into a [`DeferredUserOut<T>`] for asynchronous
    /// completion outside the syscall frame (`None` for kernel mode or null).
    #[inline]
    pub fn defer(
        self,
        process: crate::ob::object::ObRef<crate::ps::process::Process>,
    ) -> Option<DeferredUserOut<T>> {
        if !self.rq.is_user() || self.ptr.is_null() {
            return None;
        }
        Some(DeferredUserOut {
            va: self.ptr.expose_provenance(),
            process,
            _marker: PhantomData,
        })
    }
}

#[allow(dead_code)]
impl<'s> UserOut<'s, IO_STATUS_BLOCK> {
    /// Fault-protected write of `IO_STATUS_BLOCK`, zeroing its 4-byte inter-field padding.
    #[inline]
    pub fn write_iosb(self, value: IO_STATUS_BLOCK) -> Result<(), NTSTATUS> {
        // SAFETY: `UserOut` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { write_iosb(self.ptr, value, self.rq.raw_mode()) }
    }

    /// Non-consuming `IO_STATUS_BLOCK` write (for multi-branch paths).
    #[inline]
    pub fn write_iosb_mut(&mut self, value: IO_STATUS_BLOCK) -> Result<(), NTSTATUS> {
        // SAFETY: `UserOut` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { write_iosb(self.ptr, value, self.rq.raw_mode()) }
    }

    /// Raw `IO_STATUS_BLOCK` pointer for async IRP completion registration.
    #[inline(always)]
    pub(crate) fn as_raw_iosb(&self) -> *mut IO_STATUS_BLOCK {
        self.ptr
    }
}

#[allow(dead_code)]
impl<'s> UserOut<'s, UNICODE_STRING> {
    /// Fault-protected write of `UNICODE_STRING`, zeroing its 4-byte inter-field padding.
    #[inline]
    pub fn write_unicode_string(self, value: UNICODE_STRING) -> Result<(), NTSTATUS> {
        // SAFETY: `UserOut` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { write_unicode_string(self.ptr, value, self.rq.raw_mode()) }
    }
}

#[allow(dead_code)]
impl<'s> UserOut<'s, nk_ntabi::alpc::PORT_MESSAGE> {
    /// Fault-protected write of a `PORT_MESSAGE` header followed by `payload`.
    #[inline]
    pub fn write_port_message(
        self,
        hdr: nk_ntabi::alpc::PORT_MESSAGE,
        payload: &[u8],
    ) -> Result<(), NTSTATUS> {
        let mode = self.rq.raw_mode();
        let ptr = self.ptr;
        // SAFETY: `UserOut` invariant for kernel; probes/fault-copies for user.
        unsafe { write(ptr, hdr, mode) }?;
        if !payload.is_empty() {
            let dst = ptr
                .cast::<u8>()
                .wrapping_add(size_of::<nk_ntabi::alpc::PORT_MESSAGE>());
            // SAFETY: caller's `PORT_MESSAGE` buffer accommodates `payload` per `hdr.DataLength`.
            unsafe { copy_to_caller(dst, payload, mode) }?;
        }
        Ok(())
    }
}

/// Scoped, non-`Copy` read-write caller pointer tied to a syscall [`Requestor`]
/// lifetime (`SVC-6`, `SVC-15`).
///
/// Reading consumes `self` and yields `(value, UserOut<'s, T>)` so the caller
/// slot can be written back without ever being re-read (preventing TOCTOU).
pub struct UserInOut<'s, T> {
    ptr: *mut T,
    rq: &'s Requestor<'s>,
}

#[allow(dead_code)]
impl<'s, T> UserInOut<'s, T> {
    /// Wrap a raw caller in/out pointer bound to `rq`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for reading and writing `T`.
    #[inline(always)]
    pub unsafe fn new(ptr: *mut T, rq: &'s Requestor<'s>) -> Self {
        Self { ptr, rq }
    }

    /// Construct a null `UserInOut<'s, T>` bound to `rq`.
    #[inline(always)]
    pub const fn null(rq: &'s Requestor<'s>) -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            rq,
        }
    }

    #[inline(always)]
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn addr(&self) -> usize {
        self.ptr.addr()
    }

    /// Downgrade into a write-only [`UserOut<'s, T>`] without reading.
    #[inline(always)]
    pub fn into_out(self) -> UserOut<'s, T> {
        UserOut {
            ptr: self.ptr,
            rq: self.rq,
        }
    }
}

#[allow(dead_code)]
impl<'s, T: FromBytes> UserInOut<'s, T> {
    /// Consuming single-fetch read returning `(value, write_only_out)`.
    #[inline]
    pub fn read_for_write(self) -> Result<(T, UserOut<'s, T>), NTSTATUS> {
        // SAFETY: `UserInOut` invariant for kernel; rejects null and probes/fault-copies for user.
        let val = unsafe { read(self.ptr, self.rq.raw_mode()) }?;
        Ok((
            val,
            UserOut {
                ptr: self.ptr,
                rq: self.rq,
            },
        ))
    }

    /// Consuming single-fetch optional read returning `(Option<value>, write_only_out)`.
    #[inline]
    pub fn read_opt_for_write(self) -> Result<(Option<T>, UserOut<'s, T>), NTSTATUS> {
        let out = UserOut {
            ptr: self.ptr,
            rq: self.rq,
        };
        if self.ptr.is_null() {
            Ok((None, out))
        } else {
            // SAFETY: `UserInOut` invariant for kernel; probes/fault-copies for user.
            let val = unsafe { read(self.ptr, self.rq.raw_mode()) }?;
            Ok((Some(val), out))
        }
    }

    /// Consuming single-fetch capture into [`Captured<T>`] returning `(captured, write_only_out)`.
    #[inline]
    pub fn capture_for_write(self) -> Result<(Captured<T>, UserOut<'s, T>), NTSTATUS> {
        let mode = self.rq.mode();
        let (val, out) = self.read_for_write()?;
        Ok((Captured { val, mode }, out))
    }

    /// Consuming single-fetch read when no write-back is needed.
    #[inline]
    pub fn read(self) -> Result<T, NTSTATUS> {
        self.read_for_write().map(|(v, _)| v)
    }
}

#[allow(dead_code)]
impl<'s, T: IntoBytes> UserInOut<'s, T> {
    /// Consuming write when the input value is not needed.
    #[inline]
    pub fn write(self, value: T) -> Result<(), NTSTATUS> {
        self.into_out().write(value)
    }

    /// Consuming optional write (`Ok(())` when null).
    #[inline]
    pub fn write_opt(self, value: T) -> Result<(), NTSTATUS> {
        self.into_out().write_opt(value)
    }
}

#[allow(dead_code)]
impl<'s> UserInOut<'s, UNICODE_STRING> {
    /// Single-fetch the caller's `UNICODE_STRING` header, returning the header,
    /// a write-only [`UserOutBuf<'s>`] covering `(Buffer, MaximumLength)`, and
    /// a write-only [`UserOut<'s, UNICODE_STRING>`] to write back updated `Length`.
    #[inline]
    pub fn open_target_buf(
        self,
    ) -> Result<(UNICODE_STRING, UserOutBuf<'s>, UserOut<'s, UNICODE_STRING>), NTSTATUS> {
        let rq = self.rq;
        let (us, out) = self.read_for_write()?;
        let buf = UserOutBuf {
            ptr: us.Buffer.cast::<u8>(),
            len: Ok(if us.Buffer.is_null() {
                0
            } else {
                usize::from(us.MaximumLength)
            }),
            rq,
        };
        Ok((us, buf, out))
    }
}

#[allow(dead_code)]
impl<'s> UserInOut<'s, nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES> {
    /// Single-fetch the `ALPC_MESSAGE_ATTRIBUTES` header and open a length-bounded
    /// `UserInOutBuf<'s>` covering its allocated attributes.
    #[inline]
    pub fn open_attr_buf(
        self,
    ) -> Result<(nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES, UserInOutBuf<'s>), NTSTATUS> {
        let rq = self.rq;
        let ptr = self.ptr;
        let hdr = self.read()?;
        let total = <nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES as CallerLayout>::extent(&hdr);
        Ok((
            hdr,
            UserInOutBuf {
                ptr: ptr.cast(),
                len: Ok(total),
                rq,
            },
        ))
    }
}

/// Scoped, non-`Copy` pointer to a self-delimiting Windows security structure
/// (`SID`, `ACL`, or `SECURITY_DESCRIPTOR`), tied to [`Requestor`].
pub struct UserSelfDelimited<'s> {
    ptr: *const u8,
    rq: &'s Requestor<'s>,
}

#[allow(dead_code)]
impl<'s> UserSelfDelimited<'s> {
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or point to a valid self-delimiting
    /// security structure (`SID`, `ACL`, or `SECURITY_DESCRIPTOR`).
    #[inline(always)]
    pub unsafe fn new(ptr: *const u8, rq: &'s Requestor<'s>) -> Self {
        Self { ptr, rq }
    }

    #[inline(always)]
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    /// Consuming capture of a binary Windows SID via `se::capture_sid`.
    #[inline]
    pub fn capture_sid(self) -> Result<Vec<u8>, NTSTATUS> {
        // SAFETY: `UserSelfDelimited` invariant for kernel; `se::capture_sid` probes/validates for user.
        unsafe { crate::se::capture_sid(self.ptr, self.rq.raw_mode()) }
    }

    /// Consuming capture of an `ACL` via `se::capture_acl`.
    #[inline]
    pub fn capture_acl(self) -> Result<Vec<u8>, NTSTATUS> {
        // SAFETY: `UserSelfDelimited` invariant for kernel; `se::capture_acl` probes/validates for user.
        unsafe { crate::se::capture_acl(self.ptr, self.rq.raw_mode()) }
    }

    /// Consuming capture of a security descriptor via `se::capture_sd`.
    #[inline]
    pub fn capture_sd(self) -> Result<crate::se::Copies, NTSTATUS> {
        // SAFETY: `UserSelfDelimited` invariant for kernel; `se::capture_sd` probes/validates for user.
        unsafe { crate::se::capture_sd(self.ptr.cast(), self.rq.raw_mode()) }
    }
}

/// Scoped, non-`Copy`, length-bounded read-only caller byte buffer (`SVC-6`, `SVC-15`).
///
/// Every read/capture method consumes `self`, preventing double-fetch TOCTOU.
pub struct UserInBuf<'s> {
    ptr: *const u8,
    len: Result<usize, NTSTATUS>,
    rq: &'s Requestor<'s>,
}

#[allow(dead_code)]
impl<'s> UserInBuf<'s> {
    /// # Safety
    /// For `KernelMode`, if `len` is `Ok(n)`, `ptr` must be null or readable
    /// for `n` bytes, and any nested pointers must satisfy `KernelMode` contracts.
    #[inline(always)]
    pub unsafe fn new_result(
        ptr: *const u8,
        len: Result<usize, NTSTATUS>,
        rq: &'s Requestor<'s>,
    ) -> Self {
        Self { ptr, len, rq }
    }

    #[inline(always)]
    pub const fn null(rq: &'s Requestor<'s>) -> Self {
        Self {
            ptr: core::ptr::null(),
            len: Ok(0),
            rq,
        }
    }

    #[inline(always)]
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn addr(&self) -> usize {
        self.ptr.addr()
    }

    #[inline(always)]
    pub fn len_checked(&self) -> Result<usize, NTSTATUS> {
        self.len
    }

    /// Probe `[self, self + len)` for reading with alignment `align`.
    #[inline]
    pub fn probe_read(&self, len: usize, align: usize) -> Result<(), NTSTATUS> {
        let avail = self.len?;
        if len == 0 {
            return Ok(());
        }
        if self.ptr.is_null() || len > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        probe_read(self.ptr.addr(), len, align, self.rq.raw_mode())
    }

    /// Consuming single-shot copy of the entire buffer (`self.len_checked()?` bytes).
    #[inline]
    pub fn capture_all(self) -> Result<Vec<u8>, NTSTATUS> {
        let avail = self.len?;
        self.capture_bytes(avail)
    }

    /// Consuming single-shot copy of `len` bytes into a freshly allocated `Vec<u8>`.
    #[inline]
    pub fn capture_bytes(self, len: usize) -> Result<Vec<u8>, NTSTATUS> {
        let avail = self.len?;
        if len == 0 {
            return Ok(Vec::new());
        }
        if self.ptr.is_null() || len > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: bounds `[ptr, ptr + avail)` checked; probed/fault-copied for user.
        unsafe { capture_bytes(self.ptr, len, self.rq.raw_mode()) }
    }

    /// Consuming single-shot copy of `dst.len()` bytes into `dst`.
    #[inline]
    pub fn copy_to_slice(self, dst: &mut [u8]) -> Result<(), NTSTATUS> {
        let avail = self.len?;
        if dst.is_empty() {
            return Ok(());
        }
        if self.ptr.is_null() || dst.len() > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: bounds checked; probed/fault-copied for user.
        unsafe { copy_from_caller(dst, self.ptr, self.rq.raw_mode()) }
    }

    /// Consuming single-fetch read of `T` at offset 0.
    #[inline]
    pub fn read<T: FromBytes>(self) -> Result<T, NTSTATUS> {
        let avail = self.len?;
        if self.ptr.is_null() || size_of::<T>() > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: bounds checked; probed/fault-copied for user.
        unsafe { read(self.ptr.cast::<T>(), self.rq.raw_mode()) }
    }

    /// Consuming single-fetch capture of `T` into [`Captured<T>`].
    #[inline]
    pub fn capture<T: FromBytes>(self) -> Result<Captured<T>, NTSTATUS> {
        let mode = self.rq.mode();
        let val = self.read()?;
        Ok(Captured { val, mode })
    }

    /// Consuming capture of a `UNICODE_STRING` stored at offset 0.
    #[inline]
    pub fn capture_unicode_string(self) -> Result<Vec<u16>, NTSTATUS> {
        let avail = self.len?;
        if self.ptr.is_null() || avail < size_of::<UNICODE_STRING>() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: `avail >= size_of::<UNICODE_STRING>()` verified above.
        unsafe { capture_unicode_string(self.ptr.cast(), self.rq.raw_mode()) }
    }

    /// Extract raw pointer and checked length for `io::file::Buffer::from_user_in`.
    #[inline(always)]
    pub(crate) fn into_raw_parts(self) -> Result<(*const u8, usize), NTSTATUS> {
        let len = self.len?;
        Ok((self.ptr, len))
    }
}

/// Scoped, non-`Copy`, length-bounded write-only caller byte buffer (`SVC-6`, `SVC-15`).
pub struct UserOutBuf<'s> {
    ptr: *mut u8,
    len: Result<usize, NTSTATUS>,
    rq: &'s Requestor<'s>,
}

#[allow(dead_code)]
impl<'s> UserOutBuf<'s> {
    /// # Safety
    /// For `KernelMode`, if `len` is `Ok(n)`, `ptr` must be null or writable for `n` bytes.
    #[inline(always)]
    pub unsafe fn new_result(
        ptr: *mut u8,
        len: Result<usize, NTSTATUS>,
        rq: &'s Requestor<'s>,
    ) -> Self {
        Self { ptr, len, rq }
    }

    #[inline(always)]
    pub const fn null(rq: &'s Requestor<'s>) -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            len: Ok(0),
            rq,
        }
    }

    #[inline(always)]
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn addr(&self) -> usize {
        self.ptr.addr()
    }

    #[inline(always)]
    pub fn len_checked(&self) -> Result<usize, NTSTATUS> {
        self.len
    }

    /// Fault-protected write of `T` at offset 0 (bounds-checked against `self.len`).
    #[inline]
    pub fn write<T: IntoBytes>(&mut self, value: T) -> Result<(), NTSTATUS> {
        self.write_at(0, value)
    }

    /// Fault-protected write of `T` at `byte_offset` bytes (bounds-checked).
    #[inline]
    pub fn write_at<T: IntoBytes>(&mut self, byte_offset: usize, value: T) -> Result<(), NTSTATUS> {
        let avail = self.len?;
        if self.ptr.is_null() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let Some(end) = byte_offset.checked_add(size_of::<T>()) else {
            return Err(STATUS_ACCESS_VIOLATION);
        };
        if end > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let p = self.ptr.wrapping_add(byte_offset).cast::<T>();
        // SAFETY: `[byte_offset, end)` is within `[0, avail)` and `ptr` is non-null.
        unsafe { write(p, value, self.rq.raw_mode()) }
    }

    /// Fault-protected copy of `src` at offset 0 (bounds-checked).
    #[inline]
    pub fn copy_from_slice(&mut self, src: &[u8]) -> Result<(), NTSTATUS> {
        self.write_slice_at(0, src)
    }

    /// Fault-protected copy of `src` at `byte_offset` bytes (bounds-checked).
    #[inline]
    pub fn write_slice_at(&mut self, byte_offset: usize, src: &[u8]) -> Result<(), NTSTATUS> {
        let avail = self.len?;
        if src.is_empty() {
            return Ok(());
        }
        let Some(end) = byte_offset.checked_add(src.len()) else {
            return Err(STATUS_ACCESS_VIOLATION);
        };
        if self.ptr.is_null() || end > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: `[byte_offset, end)` is within `[0, avail)` and `ptr` is non-null.
        unsafe { copy_to_caller(self.ptr.wrapping_add(byte_offset), src, self.rq.raw_mode()) }
    }

    /// Write a `UNICODE_STRING` at offset 0 with inter-field padding deterministically zeroed.
    #[inline]
    pub fn write_unicode_string(&mut self, value: UNICODE_STRING) -> Result<(), NTSTATUS> {
        let avail = self.len?;
        if self.ptr.is_null() || avail < size_of::<UNICODE_STRING>() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: `avail >= size_of::<UNICODE_STRING>()` verified above.
        unsafe { write_unicode_string(self.ptr.cast(), value, self.rq.raw_mode()) }
    }

    /// Advance this output buffer forward by `byte_offset` bytes, shrinking `len`.
    #[inline]
    pub fn offset(self, byte_offset: usize) -> Result<Self, NTSTATUS> {
        let avail = self.len?;
        if byte_offset > avail || (byte_offset > 0 && self.ptr.is_null()) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        Ok(Self {
            ptr: self.ptr.wrapping_add(byte_offset),
            len: Ok(avail - byte_offset),
            rq: self.rq,
        })
    }

    /// Extract raw pointer and checked length for `io::file::Buffer::from_user_out`.
    #[inline(always)]
    pub(crate) fn into_raw_parts(self) -> Result<(*mut u8, usize), NTSTATUS> {
        let len = self.len?;
        Ok((self.ptr, len))
    }
}

/// Scoped, non-`Copy`, length-bounded read-write caller byte buffer (`SVC-6`, `SVC-15`).
///
/// Every read/capture method consumes `self` and returns a write-only
/// [`UserOutBuf<'s>`], preventing double-fetch TOCTOU on in/out buffers.
pub struct UserInOutBuf<'s> {
    ptr: *mut u8,
    len: Result<usize, NTSTATUS>,
    rq: &'s Requestor<'s>,
}

#[allow(dead_code)]
impl<'s> UserInOutBuf<'s> {
    /// # Safety
    /// For `KernelMode`, if `len` is `Ok(n)`, `ptr` must be null or readable
    /// and writable for `n` bytes.
    #[inline(always)]
    pub unsafe fn new_result(
        ptr: *mut u8,
        len: Result<usize, NTSTATUS>,
        rq: &'s Requestor<'s>,
    ) -> Self {
        Self { ptr, len, rq }
    }

    #[inline(always)]
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn addr(&self) -> usize {
        self.ptr.addr()
    }

    #[inline(always)]
    pub fn len_checked(&self) -> Result<usize, NTSTATUS> {
        self.len
    }

    /// Probe `[self, self + len)` for reading with alignment `align`.
    #[inline]
    pub fn probe_read(&self, len: usize, align: usize) -> Result<(), NTSTATUS> {
        let avail = self.len?;
        if len == 0 {
            return Ok(());
        }
        if self.ptr.is_null() || len > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        probe_read(self.ptr.addr(), len, align, self.rq.raw_mode())
    }

    /// Downgrade into a write-only [`UserOutBuf<'s>`] without reading.
    #[inline(always)]
    pub fn into_out(self) -> UserOutBuf<'s> {
        UserOutBuf {
            ptr: self.ptr,
            len: self.len,
            rq: self.rq,
        }
    }

    /// Consuming single-shot copy of `len` input bytes, returning `(bytes, write_only_out)`.
    #[inline]
    pub fn capture_for_write(self, len: usize) -> Result<(Vec<u8>, UserOutBuf<'s>), NTSTATUS> {
        let avail = self.len?;
        let bytes = if len == 0 {
            Vec::new()
        } else {
            if self.ptr.is_null() || len > avail {
                return Err(STATUS_ACCESS_VIOLATION);
            }
            // SAFETY: bounds checked; probed/fault-copied for user.
            unsafe { capture_bytes(self.ptr.cast_const(), len, self.rq.raw_mode()) }?
        };
        Ok((bytes, self.into_out()))
    }

    /// Consuming single-shot copy of the entire buffer, returning `(bytes, write_only_out)`.
    #[inline]
    pub fn capture_all_for_write(self) -> Result<(Vec<u8>, UserOutBuf<'s>), NTSTATUS> {
        let avail = self.len?;
        self.capture_for_write(avail)
    }

    /// Consuming single-shot copy into `dst`, returning a write-only [`UserOutBuf<'s>`].
    #[inline]
    pub fn copy_to_slice_for_write(self, dst: &mut [u8]) -> Result<UserOutBuf<'s>, NTSTATUS> {
        let avail = self.len?;
        if !dst.is_empty() {
            if self.ptr.is_null() || dst.len() > avail {
                return Err(STATUS_ACCESS_VIOLATION);
            }
            // SAFETY: bounds checked; probed/fault-copied for user.
            unsafe { copy_from_caller(dst, self.ptr.cast_const(), self.rq.raw_mode()) }?;
        }
        Ok(self.into_out())
    }

    /// Consuming single-fetch read of `T` at offset 0, returning `(val, write_only_out)`.
    #[inline]
    pub fn read_for_write<T: FromBytes>(self) -> Result<(T, UserOutBuf<'s>), NTSTATUS> {
        let avail = self.len?;
        if self.ptr.is_null() || size_of::<T>() > avail {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: bounds checked; probed/fault-copied for user.
        let val = unsafe { read(self.ptr.cast::<T>(), self.rq.raw_mode()) }?;
        Ok((val, self.into_out()))
    }

    /// Consuming single-fetch read of `T` at offset 0 when no write-back is needed.
    #[inline]
    pub fn read<T: FromBytes>(self) -> Result<T, NTSTATUS> {
        self.read_for_write().map(|(v, _)| v)
    }

    /// Consuming capture of a `UNICODE_STRING` stored at offset 0.
    #[inline]
    pub fn capture_unicode_string(self) -> Result<Vec<u16>, NTSTATUS> {
        let avail = self.len?;
        if self.ptr.is_null() || avail < size_of::<UNICODE_STRING>() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: `avail >= size_of::<UNICODE_STRING>()` verified above.
        unsafe { capture_unicode_string(self.ptr.cast(), self.rq.raw_mode()) }
    }
}

/// Specification for a header-counted caller buffer whose length is derived
/// from a single read of `Self::Header` at the syscall boundary (`SVC-5`).
pub trait CountedSpec {
    type Header: FromBytes + Copy;
    /// Byte offset from the structure start to the variable trailing payload.
    const TAIL_OFFSET: usize;
    /// Compute the trailing byte count after `TAIL_OFFSET` from the captured header.
    fn tail_len(hdr: &Self::Header) -> Result<usize, NTSTATUS>;
}

/// `TOKEN_GROUPS`: `GroupCount: u32`, 4-byte pad, `[SID_AND_ATTRIBUTES; GroupCount]`.
pub struct TokenGroupsSpec;
impl CountedSpec for TokenGroupsSpec {
    type Header = u32;
    const TAIL_OFFSET: usize = 8;
    #[inline]
    fn tail_len(count: &u32) -> Result<usize, NTSTATUS> {
        (*count as usize)
            .checked_mul(16)
            .ok_or(STATUS_INVALID_PARAMETER)
    }
}

/// `TOKEN_PRIVILEGES`: `PrivilegeCount: u32`, `[LUID_AND_ATTRIBUTES; PrivilegeCount]`.
pub struct TokenPrivilegesSpec;
impl CountedSpec for TokenPrivilegesSpec {
    type Header = u32;
    const TAIL_OFFSET: usize = 4;
    #[inline]
    fn tail_len(count: &u32) -> Result<usize, NTSTATUS> {
        (*count as usize)
            .checked_mul(12)
            .ok_or(STATUS_INVALID_PARAMETER)
    }
}

/// `PRIVILEGE_SET` leading header (`PrivilegeCount: u32`, `Control: u32`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PrivilegeSetHeader {
    pub privilege_count: u32,
    pub control: u32,
}

// SAFETY: two `u32` fields, zero padding, all bit patterns valid.
unsafe impl FromBytes for PrivilegeSetHeader {}

/// `PRIVILEGE_SET`: `(PrivilegeCount, Control)`, `[LUID_AND_ATTRIBUTES; PrivilegeCount]`.
pub struct PrivilegeSetSpec;
impl CountedSpec for PrivilegeSetSpec {
    type Header = PrivilegeSetHeader;
    const TAIL_OFFSET: usize = 8;
    #[inline]
    fn tail_len(hdr: &PrivilegeSetHeader) -> Result<usize, NTSTATUS> {
        (hdr.privilege_count as usize)
            .checked_mul(12)
            .ok_or(STATUS_INVALID_PARAMETER)
    }
}

/// `PS_ATTRIBUTE_LIST`: `TotalLength: usize`, trailing `PS_ATTRIBUTE` entries.
pub struct PsAttrListSpec;
impl CountedSpec for PsAttrListSpec {
    type Header = usize;
    const TAIL_OFFSET: usize = size_of::<usize>();
    #[inline]
    fn tail_len(total: &usize) -> Result<usize, NTSTATUS> {
        total
            .checked_sub(Self::TAIL_OFFSET)
            .ok_or(STATUS_INVALID_PARAMETER)
    }
}

/// `RTL_USER_PROCESS_PARAMETERS`: `MaximumLength: u32`, trailing parameter block.
pub struct ProcessParamsSpec;
impl CountedSpec for ProcessParamsSpec {
    type Header = u32;
    const TAIL_OFFSET: usize = size_of::<u32>();
    #[inline]
    fn tail_len(max_len: &u32) -> Result<usize, NTSTATUS> {
        const MIN_LEN: usize = size_of::<nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS>();
        let raw = *max_len as usize;
        if raw < MIN_LEN {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        Ok(raw - Self::TAIL_OFFSET)
    }
}

/// Single-fetch header-counted caller input buffer (`SVC-5`).
///
/// The syscall thunk reads `S::Header` ONCE and stores the result inside
/// `UserCounted`. The service consumes `self` to copy only the trailing payload
/// bytes, so the leading count/length can never be double-fetched or race
/// between bounds calculation and payload parsing.
pub struct UserCounted<'s, S: CountedSpec> {
    ptr: *const u8,
    header: Result<Option<(S::Header, usize)>, NTSTATUS>,
    rq: &'s Requestor<'s>,
}

#[allow(dead_code)]
impl<'s, S: CountedSpec> UserCounted<'s, S> {
    /// Capture `S::Header` once at the syscall thunk and compute `tail_len`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or point to a valid `S` structure.
    #[inline]
    pub unsafe fn from_raw(ptr: *const u8, rq: &'s Requestor<'s>) -> Self {
        let header = if ptr.is_null() {
            Ok(None)
        } else {
            // SAFETY: per the contract; fault-protected for `UserMode`.
            unsafe { read::<S::Header>(ptr.cast(), rq.raw_mode()) }.and_then(|h| {
                let tail = S::tail_len(&h)?;
                Ok(Some((h, tail)))
            })
        };
        Self { ptr, header, rq }
    }

    #[inline(always)]
    pub const fn null(rq: &'s Requestor<'s>) -> Self {
        Self {
            ptr: core::ptr::null(),
            header: Ok(None),
            rq,
        }
    }

    #[inline(always)]
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub fn addr(&self) -> usize {
        self.ptr.addr()
    }

    /// Return the already-captured header without re-reading caller memory.
    #[inline]
    pub fn header(&self) -> Result<Option<S::Header>, NTSTATUS> {
        self.header.map(|opt| opt.map(|(h, _)| h))
    }

    /// Consume `self` and copy the trailing payload bytes `[TAIL_OFFSET..TAIL_OFFSET+tail_len]`
    /// once, enforcing `tail_len <= max_tail` (returning `too_big` if exceeded).
    #[inline]
    #[allow(clippy::type_complexity)]
    pub fn capture_tail_capped(
        self,
        max_tail: usize,
        too_big: NTSTATUS,
    ) -> Result<Option<(S::Header, Vec<u8>)>, NTSTATUS> {
        let Some((hdr, tail_len)) = self.header? else {
            return Ok(None);
        };
        if tail_len > max_tail {
            return Err(too_big);
        }
        let tail = if tail_len == 0 {
            Vec::new()
        } else {
            let tail_ptr = self.ptr.wrapping_add(S::TAIL_OFFSET);
            // SAFETY: `hdr` and `tail_len` were validated above; probed/fault-copied for user.
            unsafe { capture_bytes(tail_ptr, tail_len, self.rq.raw_mode()) }?
        };
        Ok(Some((hdr, tail)))
    }
}

/// Single-fetch header-counted caller in/out buffer (e.g. `NtPrivilegeCheck`'s
/// `PRIVILEGE_SET`, `SVC-5`).
pub struct UserCountedInOut<'s, S: CountedSpec> {
    ptr: *mut u8,
    header: Result<Option<(S::Header, usize)>, NTSTATUS>,
    rq: &'s Requestor<'s>,
}

#[allow(dead_code)]
impl<'s, S: CountedSpec> UserCountedInOut<'s, S> {
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or point to a valid mutable `S` structure.
    #[inline]
    pub unsafe fn from_raw(ptr: *mut u8, rq: &'s Requestor<'s>) -> Self {
        let header = if ptr.is_null() {
            Ok(None)
        } else {
            // SAFETY: per the contract; fault-protected for `UserMode`.
            unsafe { read::<S::Header>(ptr.cast(), rq.raw_mode()) }.and_then(|h| {
                let tail = S::tail_len(&h)?;
                Ok(Some((h, tail)))
            })
        };
        Self { ptr, header, rq }
    }

    /// Consume `self`, copy the trailing payload bytes once, and return a
    /// write-only [`UserOutBuf<'s>`] covering the trailing payload for write-back.
    #[inline]
    #[allow(clippy::type_complexity)]
    pub fn capture_tail_for_write(
        self,
        max_tail: usize,
        too_big: NTSTATUS,
    ) -> Result<Option<(S::Header, Vec<u8>, UserOutBuf<'s>)>, NTSTATUS> {
        let Some((hdr, tail_len)) = self.header? else {
            return Ok(None);
        };
        if tail_len > max_tail {
            return Err(too_big);
        }
        let tail_ptr = self.ptr.wrapping_add(S::TAIL_OFFSET);
        let tail = if tail_len == 0 {
            Vec::new()
        } else {
            // SAFETY: `hdr` and `tail_len` validated above; probed/fault-copied for user.
            unsafe { capture_bytes(tail_ptr.cast_const(), tail_len, self.rq.raw_mode()) }?
        };
        let out = UserOutBuf {
            ptr: tail_ptr,
            len: Ok(tail_len),
            rq: self.rq,
        };
        Ok(Some((hdr, tail, out)))
    }
}

#[allow(dead_code)]
impl<'s> UserCounted<'s, TokenGroupsSpec> {
    /// Single-fetch capture of `TOKEN_GROUPS`: reuses the thunk's captured
    /// `GroupCount`, copies `[8..8 + count * 16]` once, and returns each
    /// `SID_AND_ATTRIBUTES` wrapped in [`Captured`] for typed `nested!` SID capture.
    pub fn capture_entries(
        self,
        max_count: usize,
    ) -> Result<Option<Vec<Captured<nk_ntabi::se::SID_AND_ATTRIBUTES>>>, NTSTATUS> {
        let mode = self.rq.mode();
        let Some((count, tail)) = self.capture_tail_capped(
            max_count * size_of::<nk_ntabi::se::SID_AND_ATTRIBUTES>(),
            STATUS_INVALID_PARAMETER,
        )?
        else {
            return Ok(None);
        };
        let Ok(mut out) = crate::rt::try_vec_with_capacity(count as usize) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        for chunk in tail
            .as_chunks::<{ size_of::<nk_ntabi::se::SID_AND_ATTRIBUTES>() }>()
            .0
        {
            // SAFETY: `SID_AND_ATTRIBUTES: FromBytes`; `chunk` has exact size.
            let val = unsafe {
                core::ptr::read_unaligned(chunk.as_ptr().cast::<nk_ntabi::se::SID_AND_ATTRIBUTES>())
            };
            out.push(Captured { val, mode });
        }
        Ok(Some(out))
    }
}

#[allow(dead_code)]
impl<'s> UserCounted<'s, TokenPrivilegesSpec> {
    /// Single-fetch capture of `TOKEN_PRIVILEGES`: reuses the thunk's captured
    /// `PrivilegeCount` and copies `[4..4 + count * 12]` once.
    pub fn capture_entries(
        self,
        max_count: usize,
    ) -> Result<Option<Vec<nk_ntabi::se::LUID_AND_ATTRIBUTES>>, NTSTATUS> {
        let Some((count, tail)) = self.capture_tail_capped(
            max_count * size_of::<nk_ntabi::se::LUID_AND_ATTRIBUTES>(),
            STATUS_INVALID_PARAMETER,
        )?
        else {
            return Ok(None);
        };
        let Ok(mut out) = crate::rt::try_vec_with_capacity(count as usize) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        for chunk in tail
            .as_chunks::<{ size_of::<nk_ntabi::se::LUID_AND_ATTRIBUTES>() }>()
            .0
        {
            // SAFETY: `LUID_AND_ATTRIBUTES: FromBytes`; `chunk` has exact size.
            let val = unsafe {
                core::ptr::read_unaligned(
                    chunk.as_ptr().cast::<nk_ntabi::se::LUID_AND_ATTRIBUTES>(),
                )
            };
            out.push(val);
        }
        Ok(Some(out))
    }
}

#[allow(dead_code)]
impl<'s> UserCountedInOut<'s, PrivilegeSetSpec> {
    /// Single-fetch capture of `PRIVILEGE_SET`: reuses the thunk's captured
    /// `(PrivilegeCount, Control)`, copies the trailing `LUID_AND_ATTRIBUTES`
    /// array once, and returns a write-only [`UserOutBuf`] covering the array.
    #[allow(clippy::type_complexity)]
    pub fn capture_entries_for_write(
        self,
        max_count: usize,
    ) -> Result<
        Option<(
            PrivilegeSetHeader,
            Vec<nk_ntabi::se::LUID_AND_ATTRIBUTES>,
            UserOutBuf<'s>,
        )>,
        NTSTATUS,
    > {
        let Some((hdr, tail, out_buf)) = self.capture_tail_for_write(
            max_count * size_of::<nk_ntabi::se::LUID_AND_ATTRIBUTES>(),
            STATUS_INVALID_PARAMETER,
        )?
        else {
            return Ok(None);
        };
        let Ok(mut entries) = crate::rt::try_vec_with_capacity(hdr.privilege_count as usize) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        for chunk in tail
            .as_chunks::<{ size_of::<nk_ntabi::se::LUID_AND_ATTRIBUTES>() }>()
            .0
        {
            // SAFETY: `LUID_AND_ATTRIBUTES: FromBytes`; `chunk` has exact size.
            let val = unsafe {
                core::ptr::read_unaligned(
                    chunk.as_ptr().cast::<nk_ntabi::se::LUID_AND_ATTRIBUTES>(),
                )
            };
            entries.push(val);
        }
        Ok(Some((hdr, entries, out_buf)))
    }
}

#[allow(dead_code)]
impl<'s> UserCounted<'s, PsAttrListSpec> {
    /// Single-fetch capture of `PS_ATTRIBUTE_LIST`: reuses the thunk's captured
    /// `TotalLength`, copies the trailing `A` (`PS_ATTRIBUTE`) array once, and
    /// returns each entry wrapped in [`Captured<A>`].
    pub fn capture_attributes<A: FromBytes>(
        self,
        max_total: usize,
    ) -> Result<Option<Vec<Captured<A>>>, NTSTATUS> {
        let mode = self.rq.mode();
        let Some((_total, tail)) = self.capture_tail_capped(
            max_total.saturating_sub(PsAttrListSpec::TAIL_OFFSET),
            STATUS_INVALID_PARAMETER,
        )?
        else {
            return Ok(None);
        };
        let count = tail.len() / size_of::<A>();
        let Ok(mut out) = crate::rt::try_vec_with_capacity(count) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        for i in 0..count {
            let off = i * size_of::<A>();
            // SAFETY: `A: FromBytes`; `off + size_of::<A>() <= tail.len()`.
            let val = unsafe { core::ptr::read_unaligned(tail.as_ptr().add(off).cast::<A>()) };
            out.push(Captured { val, mode });
        }
        Ok(Some(out))
    }
}

#[allow(dead_code)]
impl<'s> UserCounted<'s, ProcessParamsSpec> {
    /// Single-fetch capture of `RTL_USER_PROCESS_PARAMETERS`: reuses the
    /// thunk's captured `MaximumLength: u32`, copies `[4..max_len]` once, and
    /// returns the complete contiguous byte image `[0..max_len]` (with bytes
    /// `0..4` stamped from the captured `MaximumLength`).
    pub fn capture_full(self, max_bytes: usize) -> Result<Option<Vec<u8>>, NTSTATUS> {
        let Some((max_len, tail)) = self.capture_tail_capped(
            max_bytes.saturating_sub(ProcessParamsSpec::TAIL_OFFSET),
            STATUS_INVALID_PARAMETER,
        )?
        else {
            return Ok(None);
        };
        let Ok(mut full) = crate::rt::try_vec_with_capacity::<u8>(max_len as usize) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        full.extend_from_slice(&max_len.to_le_bytes());
        full.extend_from_slice(&tail);
        Ok(Some(full))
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
        // 2. Misaligned probe rejected with STATUS_DATATYPE_MISALIGNMENT.
        // SAFETY: testing alignment rejection in UserMode.
        let unaligned = unsafe { base.add(1).cast::<u32>() };
        if probe_read(
            unaligned.addr(),
            size_of::<u32>(),
            align_of::<u32>(),
            USER_MODE,
        ) != Err(STATUS_DATATYPE_MISALIGNMENT)
        {
            return Err("capture::probe_read did not return STATUS_DATATYPE_MISALIGNMENT");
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
        unsafe { write(word, 0xDEAD_BEEF_CAFE_BABEu64, USER_MODE) }
            .map_err(|_| "capture::write failed on mapped user page")?;
        // SAFETY: mapped user page.
        let got = unsafe { read(word, USER_MODE) }
            .map_err(|_| "capture::read failed on mapped user page")?;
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
        let mut oa_bytes = [0u8; size_of::<OBJECT_ATTRIBUTES>()];
        oa_bytes[0..4].copy_from_slice(&(size_of::<OBJECT_ATTRIBUTES>() as u32).to_le_bytes());
        oa_bytes[offset_of!(OBJECT_ATTRIBUTES, ObjectName)
            ..offset_of!(OBJECT_ATTRIBUTES, ObjectName) + 8]
            .copy_from_slice(&(us_ptr.addr() as u64).to_le_bytes());
        oa_bytes[offset_of!(OBJECT_ATTRIBUTES, Attributes)
            ..offset_of!(OBJECT_ATTRIBUTES, Attributes) + 4]
            .copy_from_slice(&(0x40u32 | OBJ_KERNEL_HANDLE).to_le_bytes());
        // SAFETY: mapped user page.
        unsafe { copy_to_caller(oa_ptr.cast::<u8>(), &oa_bytes, USER_MODE) }
            .map_err(|_| "write OBJECT_ATTRIBUTES failed")?;
        // SAFETY: mapped user page.
        let oa = unsafe { capture_object_attributes(oa_ptr, USER_MODE) }
            .map_err(|_| "capture_object_attributes failed")?
            .ok_or("capture_object_attributes returned None")?;
        if oa.attributes() != 0x40 || oa.name() != Some(&chars[..]) {
            return Err("capture_object_attributes did not strip OBJ_KERNEL_HANDLE or copy name");
        }
        // 6. Null `Caller*` must be harmless in every mode (including `KERNEL_MODE`).
        if CallerIn::<i64>::null(KERNEL_MODE).read() != Err(STATUS_ACCESS_VIOLATION) {
            return Err(
                "CallerIn::null(KERNEL_MODE).read() did not return STATUS_ACCESS_VIOLATION",
            );
        }
        if CallerIn::<i64>::null(KERNEL_MODE).read_opt() != Ok(None) {
            return Err("CallerIn::null(KERNEL_MODE).read_opt() did not return Ok(None)");
        }
        if CallerOut::<u32>::null(KERNEL_MODE).write(1) != Err(STATUS_ACCESS_VIOLATION) {
            return Err(
                "CallerOut::null(KERNEL_MODE).write() did not return STATUS_ACCESS_VIOLATION",
            );
        }
        if CallerOut::<u32>::null(KERNEL_MODE).write_opt(1) != Ok(()) {
            return Err("CallerOut::null(KERNEL_MODE).write_opt() did not return Ok(())");
        }
        if CallerInOut::<u32>::null(KERNEL_MODE).read() != Err(STATUS_ACCESS_VIOLATION)
            || CallerInOut::<u32>::null(KERNEL_MODE).write(1) != Err(STATUS_ACCESS_VIOLATION)
        {
            return Err("CallerInOut::null(KERNEL_MODE) did not return STATUS_ACCESS_VIOLATION");
        }
        let null_out_buf = CallerOutBuf {
            ptr: core::ptr::null_mut(),
            len: Ok(0),
            mode: KERNEL_MODE,
        };
        if CallerInBuf::null(KERNEL_MODE).read::<u64>() != Err(STATUS_ACCESS_VIOLATION)
            || CallerInBuf::null(KERNEL_MODE).capture_bytes(1) != Err(STATUS_ACCESS_VIOLATION)
            || null_out_buf.write(0u64) != Err(STATUS_ACCESS_VIOLATION)
            || null_out_buf.copy_from_slice(&[1]) != Err(STATUS_ACCESS_VIOLATION)
        {
            return Err("null Caller*Buf(KERNEL_MODE) did not return STATUS_ACCESS_VIOLATION");
        }
        // 7. Length bounds are enforced in `KERNEL_MODE` on `Caller*Buf` and `CallerInOut<T>`.
        let mut kbuf = [0u8; 8];
        // SAFETY: `kbuf` is a live 8-byte kernel stack array.
        let kin = unsafe { CallerInBuf::new(kbuf.as_ptr(), 8, KERNEL_MODE) };
        if kin.offset(9).is_ok()
            || kin.read_at::<u64>(1) != Err(STATUS_ACCESS_VIOLATION)
            || kin.read_at::<u64>(0) != Ok(0)
            || kin.copy_to_slice(&mut [0u8; 9]) != Err(STATUS_ACCESS_VIOLATION)
            || kin.capture_bytes(9) != Err(STATUS_ACCESS_VIOLATION)
        {
            return Err("CallerInBuf kernel-mode bounds check failed");
        }
        // SAFETY: `kbuf` is a live 8-byte mutable kernel stack array.
        let kout = unsafe { CallerOutBuf::new_result(kbuf.as_mut_ptr(), Ok(8), KERNEL_MODE) };
        if kout.offset(9).is_ok()
            || kout.write_at::<u64>(1, 0) != Err(STATUS_ACCESS_VIOLATION)
            || kout.copy_from_slice(&[0u8; 9]) != Err(STATUS_ACCESS_VIOLATION)
        {
            return Err("CallerOutBuf kernel-mode bounds check failed");
        }
        let sub = kout
            .offset(4)
            .map_err(|_| "CallerOutBuf::offset(4) failed on 8-byte buffer")?;
        sub.write(0x1122_3344u32)
            .map_err(|_| "CallerOutBuf::offset(4).write(u32) failed")?;
        if u32::from_le_bytes([kbuf[4], kbuf[5], kbuf[6], kbuf[7]]) != 0x1122_3344 {
            return Err("CallerOutBuf::offset(4).write(u32) wrote wrong bytes");
        }
        let mut kword = 0u64;
        // SAFETY: `kword` is a live 8-byte kernel local.
        let kinout = unsafe { CallerInOut::new(&raw mut kword, KERNEL_MODE) };
        if kinout.write_at::<u32>(8, 1) != Err(STATUS_ACCESS_VIOLATION) {
            return Err("CallerInOut<T> kernel-mode bounds check failed");
        }
        // 8. Verify DynLen error propagation, no silent caps, ProcessParams no clamp-up,
        //    CallerOut::probe_write null rejection, and CallerSelfDelimited null rejection.
        if CallerOut::<u32>::null(KERNEL_MODE).probe_write(1) != Err(STATUS_ACCESS_VIOLATION) {
            return Err(
                "CallerOut::null(KERNEL_MODE).probe_write() did not return STATUS_ACCESS_VIOLATION",
            );
        }
        // SAFETY: selftest passes kernel stack locals only.
        let rq_kernel = unsafe { Requestor::kernel() };
        let tiny_max_len: u32 = 4;
        // SAFETY: `tiny_max_len` is a live readable u32 header.
        let tiny_pp = unsafe {
            UserCounted::<ProcessParamsSpec>::from_raw((&raw const tiny_max_len).cast(), &rq_kernel)
        };
        if tiny_pp.capture_full(usize::MAX) != Err(STATUS_INFO_LENGTH_MISMATCH) {
            return Err("UserCounted::<ProcessParamsSpec> did not reject undersized MaximumLength");
        }
        let overflow_group_count: u32 = u32::MAX;
        // SAFETY: `overflow_group_count` is a live readable u32 header; count exceeds max_entries
        // without reading past the header.
        let big_tg = unsafe {
            UserCounted::<TokenGroupsSpec>::from_raw(
                (&raw const overflow_group_count).cast(),
                &rq_kernel,
            )
        };
        if big_tg.capture_entries(64).err() != Some(STATUS_INVALID_PARAMETER) {
            return Err("UserCounted::<TokenGroupsSpec> did not enforce max_entries bound");
        }
        // SAFETY: `unmapped` is a non-null unmapped user pointer; UserMode probe rejects it.
        if unsafe { read_len_u32(unmapped, USER_MODE) } != Err(STATUS_ACCESS_VIOLATION) {
            return Err("read_len_u32 did not propagate STATUS_ACCESS_VIOLATION");
        }
        // SAFETY: `kbuf` is non-null; deferred error is returned before any dereference.
        let deferred_in = unsafe {
            CallerInBuf::new_result(kbuf.as_ptr(), Err(STATUS_INFO_LENGTH_MISMATCH), KERNEL_MODE)
        };
        if deferred_in.read::<u32>() != Err(STATUS_INFO_LENGTH_MISMATCH)
            || deferred_in.offset(0).is_ok()
        {
            return Err("CallerInBuf did not propagate deferred length error");
        }
        // SAFETY: `kbuf` is non-null; deferred error is returned before any dereference.
        let deferred_out = unsafe {
            CallerOutBuf::new_result(
                kbuf.as_mut_ptr(),
                Err(STATUS_INFO_LENGTH_MISMATCH),
                KERNEL_MODE,
            )
        };
        if deferred_out.write(0u32) != Err(STATUS_INFO_LENGTH_MISMATCH)
            || deferred_out.copy_from_slice(&[1]) != Err(STATUS_INFO_LENGTH_MISMATCH)
        {
            return Err("CallerOutBuf did not propagate deferred length error");
        }
        let null_sd = CallerSelfDelimited {
            ptr: core::ptr::null(),
            mode: KERNEL_MODE,
        };
        let null_user_sd = UserSelfDelimited {
            ptr: core::ptr::null(),
            rq: &rq_kernel,
        };
        if null_sd.capture_sid().is_ok()
            || null_sd.capture_acl().is_ok()
            || null_user_sd.capture_sd().is_ok()
        {
            return Err("CallerSelfDelimited/UserSelfDelimited::null accepted null pointer");
        }
        Ok(())
    })();
    user::unmap_pages(va, 1);
    result
}
