//! Uniform argument capture and write-back for NT system services.
//!
//! Rules:
//! - When `PreviousMode == UserMode`, every caller pointer is probed against
//!   `MmUserProbeAddress` (`crate::lib::memory::probe`) and copied through
//!   `mm::user::copy` (fault-protected). A fault returns
//!   `STATUS_ACCESS_VIOLATION`; misalignment returns
//!   `STATUS_DATATYPE_MISALIGNMENT`.
//! - When `PreviousMode == KernelMode`, caller pointers are trusted directly,
//!   matching Windows' `PreviousMode` contract.
//! - NK never creates a Rust reference (`&T` / `&mut T`) into user memory and
//!   never touches user memory while holding a spin lock.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::pod::{FromBytes, IntoBytes};
use crate::kcore::thread;
use crate::lib::memory::probe::{self, ProbeError};
use crate::memory::user::{self, USER_PROBE_ADDRESS};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::marker::PhantomData;
use core::mem::{offset_of, size_of};
use nk_ntabi::io::{IO_STATUS_BLOCK, KERNEL_MODE, UNICODE_STRING};
use nk_ntabi::ob::{
    OBJ_EXCLUSIVE, OBJ_INHERIT, OBJ_KERNEL_HANDLE, OBJ_VALID_ATTRIBUTES, OBJECT_ATTRIBUTES,
};
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::*;

/// Typed `KPROCESSOR_MODE` replacing raw `i8` mode flags inside the syscall
/// boundary.
#[repr(i8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PreviousMode {
    Kernel = 0,
    User = 1,
}

impl PreviousMode {
    /// Convert a raw NT `KPROCESSOR_MODE` (`0` = Kernel, non-zero = User).
    #[inline]
    pub(crate) const fn from_raw(raw: i8) -> Self {
        if raw == KERNEL_MODE {
            Self::Kernel
        } else {
            Self::User
        }
    }

    /// Current thread's authoritative `KTHREAD.PreviousMode`.
    #[inline]
    pub(crate) fn current() -> Self {
        thread::previous_mode()
    }

    /// Raw NT `KPROCESSOR_MODE` representation (`0` or `1`).
    #[inline]
    pub(crate) const fn as_i8(self) -> i8 {
        self as i8
    }

    /// Whether this mode represents a user-mode caller.
    #[inline]
    pub(crate) const fn is_user(self) -> bool {
        matches!(self, Self::User)
    }

    /// Whether this mode represents a kernel-mode caller.
    #[inline]
    pub(crate) const fn is_kernel(self) -> bool {
        matches!(self, Self::Kernel)
    }
}

/// Scoped, non-`Send`, non-`Sync` token representing the calling context of a
/// single system service invocation.
///
/// Only the syscall boundary (`from_current_thread`) or explicitly `unsafe`
/// kernel-internal callers (`Requestor::kernel`) may construct a `Requestor`,
/// so `#![deny(unsafe_code)]` service bodies cannot forge `PreviousMode::Kernel`
/// to bypass handle-access or pointer-probe checks.
pub(crate) struct Requestor<'s> {
    mode: PreviousMode,
    /// Pointer-identity key of the address space (`ApcState.Process`) active
    /// when this `Requestor` was minted (`0` for `const fn Requestor::user()`,
    /// which requires `ApcStateIndex == 0`).
    entry_process: usize,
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
    pub(in crate::syscall) fn from_current_thread() -> Self {
        Self {
            mode: thread::previous_mode(),
            entry_process: crate::process::process::active_address_space_id(),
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
    pub(crate) unsafe fn from_mode(mode: PreviousMode) -> Self {
        Self {
            mode,
            entry_process: crate::process::process::active_address_space_id(),
            _scope: PhantomData,
            _not_send_sync: PhantomData,
        }
    }

    /// Mint a `PreviousMode::User` requestor.
    ///
    /// Safe because `PreviousMode::User` is strictly the least-privileged mode:
    /// every handle check enforces granted access and rejects kernel handles,
    /// and every pointer access is probed against `USER_PROBE_ADDRESS` and
    /// fault-copied through `mm::user::copy`.
    #[inline]
    pub(crate) const fn user() -> Requestor<'static> {
        Requestor {
            mode: PreviousMode::User,
            entry_process: 0,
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
    pub(crate) unsafe fn kernel() -> Self {
        Self {
            mode: PreviousMode::Kernel,
            entry_process: 0,
            _scope: PhantomData,
            _not_send_sync: PhantomData,
        }
    }

    /// The caller's `PreviousMode`.
    #[inline]
    pub(crate) const fn mode(&self) -> PreviousMode {
        self.mode
    }

    /// Effective [`PreviousMode`] for caller memory access: rejects user-mode
    /// reads/writes with `STATUS_ACCESS_VIOLATION` if the thread has attached
    /// to a different process's address space since this `Requestor` was
    /// created (or while `ApcStateIndex != 0` for unattached [`Self::user`]).
    #[inline]
    pub(crate) fn access_mode(&self) -> Result<PreviousMode, NtError> {
        if self.mode.is_user() {
            if self.entry_process == 0 {
                if thread::is_attached() {
                    return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
                }
            } else if crate::process::process::active_address_space_id() != self.entry_process {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
            }
        }
        Ok(self.mode)
    }

    /// Whether the caller is in `UserMode`.
    #[inline]
    pub(crate) const fn is_user(&self) -> bool {
        self.mode.is_user()
    }

    /// Whether the caller is in `KernelMode`.
    #[inline]
    pub(crate) const fn is_kernel(&self) -> bool {
        self.mode.is_kernel()
    }

    /// Whether this requestor holds privilege `luid` (always `true` for
    /// `KernelMode`; checks the calling thread's effective token for `UserMode`).
    #[inline]
    pub(crate) fn has_privilege(&self, luid: u64) -> bool {
        !self.is_user() || crate::security::access::has_privilege_id(luid, self)
    }

    /// Whether this requestor holds any privilege in `luids` (always `true` for
    /// `KernelMode`; `false` for `UserMode` when `luids` is empty).
    #[inline]
    pub(crate) fn has_any_privilege(&self, luids: &[u64]) -> bool {
        !self.is_user()
            || luids
                .iter()
                .any(|&luid| crate::security::access::has_privilege_id(luid, self))
    }

    /// Require privilege `luid` for `UserMode` callers, returning
    /// `Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD))` when not held.
    #[inline]
    pub(crate) fn require_privilege(&self, luid: u64) -> Result<(), NtError> {
        if self.has_privilege(luid) {
            Ok(())
        } else {
            Err(nk_ntabi::nt_err!(
                nk_ntabi::status::STATUS_PRIVILEGE_NOT_HELD
            ))
        }
    }

    /// Require at least one privilege in `luids` for `UserMode` callers
    /// (empty `luids` always succeeds).
    #[inline]
    pub(crate) fn require_any_privilege(&self, luids: &[u64]) -> Result<(), NtError> {
        if luids.is_empty() || self.has_any_privilege(luids) {
            Ok(())
        } else {
            Err(nk_ntabi::nt_err!(
                nk_ntabi::status::STATUS_PRIVILEGE_NOT_HELD
            ))
        }
    }

    /// Reject reserved access-mask bits `0x00E0_0000` for `UserMode` callers
    /// with `STATUS_ACCESS_DENIED` (matching Windows' `SeCreateAccessStateEx`).
    /// `KernelMode` callers are exempt (invalid bits are stripped by
    /// `ObjectType::handle_access`).
    #[inline]
    pub(crate) fn check_desired_access(&self, desired_access: u32) -> Result<(), NtError> {
        if self.is_user() && (desired_access & 0x00E0_0000) != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        Ok(())
    }
}

/// Maximum captured byte buffer size for single-shot capture helpers (64 MiB).
const MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;

fn map_probe(err: ProbeError) -> NtError {
    match err {
        ProbeError::AccessViolation => nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION),
        ProbeError::DatatypeMisalignment => nk_ntabi::nt_err!(STATUS_DATATYPE_MISALIGNMENT),
        ProbeError::InvalidParameter => nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER),
    }
}

/// Probe `[addr, addr + len)` for reading by `mode`.
pub(in crate::syscall) fn probe_read(
    addr: usize,
    len: usize,
    align: usize,
    mode: PreviousMode,
) -> Result<(), NtError> {
    if !mode.is_user() {
        if len > 0 && addr == 0 {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        return Ok(());
    }
    probe::check_range(addr as u64, len as u64, align as u64, USER_PROBE_ADDRESS)
        .map_err(map_probe)?;
    user::UserRange::new(addr, len).ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    Ok(())
}

/// Probe `[addr, addr + len)` for writing by `mode`, touching each page on
/// `UserMode` as Windows' `ProbeForWrite` does.
pub(in crate::syscall) fn probe_write(
    addr: usize,
    len: usize,
    align: usize,
    mode: PreviousMode,
) -> Result<(), NtError> {
    probe_read(addr, len, align, mode)?;
    if mode.is_user() && len > 0 {
        let range =
            user::UserRange::new(addr, len).ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        user::probe_range(range).map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    }
    Ok(())
}

/// Encode an [`IO_STATUS_BLOCK`] into 16 little-endian bytes with its 4-byte
/// inter-field padding deterministically zeroed so kernel stack contents are
/// never read or leaked.
#[inline]
pub(crate) fn encode_iosb(iosb: IO_STATUS_BLOCK) -> [u8; 16] {
    const _: () = {
        assert!(size_of::<IO_STATUS_BLOCK>() == 16);
        assert!(offset_of!(IO_STATUS_BLOCK, Status) == 0);
        assert!(offset_of!(IO_STATUS_BLOCK, Information) == 8);
    };
    let mut buf = [0u8; 16];
    buf[0..4].copy_from_slice(&iosb.Status.to_le_bytes());
    buf[8..16].copy_from_slice(&iosb.Information.to_le_bytes());
    buf
}

/// Encode a [`UNICODE_STRING`] into 16 little-endian bytes with its 4-byte
/// inter-field padding deterministically zeroed so kernel stack contents are
/// never read or leaked.
#[inline]
pub(crate) fn encode_unicode_string(us: UNICODE_STRING) -> [u8; 16] {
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
    buf
}

/// Copy `len` bytes from caller memory `src` into kernel raw destination `dst`
/// without forming a Rust slice over `dst` (e.g. a pinned foreign user frame).
///
/// Rejects null `src` when `len > 0` in every mode.
///
/// # Safety
/// `dst` must be valid for writing `len` bytes (non-overlapping with `src`).
/// For `KernelMode`, `src` must be null or readable for `len` bytes.
pub(in crate::syscall) unsafe fn copy_from_caller_raw(
    dst: *mut u8,
    src: *const u8,
    len: usize,
    mode: PreviousMode,
) -> Result<(), NtError> {
    if len == 0 {
        return Ok(());
    }
    if src.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    if !mode.is_user() && (src.addr() as u64) >= USER_PROBE_ADDRESS {
        // SAFETY: `dst` and `src` are valid kernel pointers per caller contract.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, len) };
        return Ok(());
    }
    if mode.is_user() {
        probe_read(src.addr(), len, 1, mode)?;
    }
    let range =
        user::UserRange::new(src.addr(), len).ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    // SAFETY: `dst` is writable kernel memory per caller contract; `range` is validated.
    unsafe { user::copy_from_user_raw(dst, range) }
        .map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
}

/// Copy `len` bytes from kernel raw source `src` into caller memory `dst`
/// without forming a Rust slice over `src` (e.g. a pinned foreign user frame).
///
/// Rejects null `dst` when `len > 0` in every mode.
///
/// # Safety
/// `src` must be valid for reading `len` bytes (non-overlapping with `dst`).
/// For `KernelMode`, `dst` must be null or writable for `len` bytes.
pub(in crate::syscall) unsafe fn copy_to_caller_raw(
    dst: *mut u8,
    src: *const u8,
    len: usize,
    mode: PreviousMode,
) -> Result<(), NtError> {
    if len == 0 {
        return Ok(());
    }
    if dst.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    if !mode.is_user() && (dst.addr() as u64) >= USER_PROBE_ADDRESS {
        // SAFETY: `dst` and `src` are valid kernel pointers per caller contract.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, len) };
        return Ok(());
    }
    if mode.is_user() {
        probe_read(dst.addr(), len, 1, mode)?;
    }
    let range =
        user::UserRange::new(dst.addr(), len).ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    // SAFETY: `src` is readable kernel memory per caller contract; `range` is validated.
    unsafe { user::copy_to_user_raw(range, src) }
        .map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
}

/// Kernel-owned copy of a caller's `OBJECT_ATTRIBUTES`.
///
/// All fields are private and `SecurityDescriptor` is captured eagerly into
/// kernel-owned [`crate::security::Copies`] at `capture_object_attributes` time so
/// no raw caller pointer or mismatched `PreviousMode` survives capture.
pub(crate) struct CapturedObjectAttributes {
    root: *mut c_void,
    name: Option<Vec<u16>>,
    attributes: u32,
    security_descriptor: Option<Result<crate::security::Copies, NtError>>,
    qos: Option<SECURITY_QUALITY_OF_SERVICE>,
    mode: PreviousMode,
}

impl CapturedObjectAttributes {
    /// Construct a kernel-owned named `OBJECT_ATTRIBUTES` snapshot with no
    /// root handle or explicit security descriptor (for kernel-internal calls).
    pub(crate) fn for_kernel_name(name: Vec<u16>, attributes: u32) -> Self {
        Self {
            root: core::ptr::null_mut(),
            name: Some(name),
            attributes,
            security_descriptor: None,
            qos: None,
            mode: PreviousMode::Kernel,
        }
    }

    /// Attach a kernel-owned security descriptor to this snapshot.
    pub(crate) fn with_security_descriptor(mut self, sd: crate::security::Copies) -> Self {
        self.security_descriptor = Some(Ok(sd));
        self
    }
}

impl CapturedObjectAttributes {
    /// Captured `RootDirectory` handle value (not a dereferenceable pointer).
    #[inline]
    pub(crate) fn root(&self) -> *mut c_void {
        self.root
    }

    /// Captured `RootDirectory` handle value as a typed [`Handle`].
    #[inline]
    pub(crate) fn root_handle(&self) -> nk_ntabi::ob::Handle {
        nk_ntabi::ob::Handle::from_raw(self.root)
    }

    /// Borrow the captured `ObjectName` UTF-16 slice, if present.
    #[inline]
    pub(crate) fn name(&self) -> Option<&[u16]> {
        self.name.as_deref()
    }

    /// Take ownership of the captured `ObjectName` buffer, if present.
    #[inline]
    pub(crate) fn take_name(&mut self) -> Option<Vec<u16>> {
        self.name.take()
    }

    /// Consume `self` and return the captured `ObjectName` buffer, if present.
    #[inline]
    pub(crate) fn into_name(self) -> Option<Vec<u16>> {
        self.name
    }

    /// Sanitized `Attributes` bitmask (`OBJ_KERNEL_HANDLE` stripped for `UserMode`).
    #[inline]
    pub(crate) fn attributes(&self) -> u32 {
        self.attributes
    }

    /// Captured `SecurityQualityOfService`, if present.
    #[inline]
    pub(crate) fn qos(&self) -> Option<SECURITY_QUALITY_OF_SERVICE> {
        self.qos
    }

    /// Eagerly captured `SecurityDescriptor`, if present.
    #[inline]
    pub(crate) fn security_descriptor(&self) -> Result<Option<&crate::security::Copies>, NtError> {
        match &self.security_descriptor {
            None => Ok(None),
            Some(Ok(sd)) => Ok(Some(sd)),
            Some(Err(st)) => Err(*st),
        }
    }

    /// Take the eagerly captured `SecurityDescriptor`, if present.
    #[inline]
    pub(crate) fn take_security_descriptor(
        &mut self,
    ) -> Result<Option<crate::security::Copies>, NtError> {
        match self.security_descriptor.take() {
            None => Ok(None),
            Some(Ok(sd)) => Ok(Some(sd)),
            Some(Err(st)) => Err(st),
        }
    }

    /// Whether the caller provided an explicit `SecurityDescriptor`.
    #[inline]
    pub(crate) fn has_security_descriptor(&self) -> bool {
        self.security_descriptor.is_some()
    }

    /// `PreviousMode` under which this `OBJECT_ATTRIBUTES` was captured.
    #[inline]
    pub(crate) fn mode(&self) -> PreviousMode {
        self.mode
    }

    /// Reject any `OBJ_*` attribute bit forbidden by `ty`'s `InvalidAttributes`
    /// with `STATUS_INVALID_PARAMETER`.
    #[inline]
    pub(crate) fn validate_for(
        &self,
        ty: &crate::object::object::ObjectType,
    ) -> Result<(), NtError> {
        if (self.attributes & ty.invalid_attributes()) != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        Ok(())
    }
}

pub(crate) use nk_ntabi::UserVa;

/// Windows 10 `NtContinueEx` `ContinueArgument` parameter: either a legacy
/// boolean (`0`/`1`) or a pointer to a caller `KCONTINUE_ARGUMENT`.
///
/// Decoded once at the syscall boundary so architecture `continue_ex` handlers
/// never inspect raw user buffer addresses to distinguish booleans from pointers.
#[must_use]
pub(crate) enum UserContinueArg<'s> {
    /// Legacy boolean `TestAlert` (`0` = false, `1` = true).
    TestAlert(bool),
    /// Pointer to a caller-supplied [`nk_ntabi::user::KCONTINUE_ARGUMENT`].
    Argument(UserIn<'s, nk_ntabi::user::KCONTINUE_ARGUMENT>),
}

impl<'s> UserContinueArg<'s> {
    /// Resolve whether `NtContinueEx` requested alert / user-APC testing.
    #[inline]
    pub(crate) fn test_alert(self) -> Result<bool, NtError> {
        match self {
            Self::TestAlert(flag) => Ok(flag),
            Self::Argument(arg_in) => {
                let arg = arg_in.read()?;
                Ok(
                    (arg.ContinueFlags & nk_ntabi::user::KCONTINUE_FLAG_TEST_ALERT) != 0
                        || arg.ContinueType == nk_ntabi::user::KCONTINUE_APC,
                )
            }
        }
    }
}

/// Optional pointer parameter whose feature is not yet implemented.
///
/// Replaces `Caller*Buf[0]` silent-ignore placeholders so the syscall boundary
/// records whether a non-null pointer was supplied and services can reject
/// unsupported non-null inputs explicitly (`reject_if_present`) instead of
/// silently discarding them.
#[must_use = "Unsupported syscall parameters must be explicitly rejected or documented as ignored"]
#[derive(Debug)]
pub(crate) struct Unsupported {
    present: bool,
}

impl Unsupported {
    /// Wrap a raw optional pointer parameter at the syscall boundary.
    #[inline(always)]
    pub(crate) const fn from_present(present: bool) -> Self {
        Self { present }
    }

    /// Construct a null (absent) `Unsupported` placeholder.
    #[inline(always)]
    pub(crate) const fn absent() -> Self {
        Self { present: false }
    }

    /// Reject a non-null caller pointer with `STATUS_NOT_SUPPORTED`.
    #[inline(always)]
    pub(crate) const fn reject_if_present(self) -> Result<(), NtError> {
        if self.present {
            Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
        } else {
            Ok(())
        }
    }

    /// Explicitly acknowledge that this unsupported/optional parameter is
    /// intentionally ignored by this service.
    #[inline(always)]
    pub(crate) const fn ignore(self, _reason: &'static str) {}
}

/// Kernel-only pointer parameter: automatically nullified when
/// constructed under `UserMode` at the syscall thunk so safe service code can
/// never accidentally dereference or queue a user-supplied pointer as a kernel
/// structure (e.g. `NtNotifyChangeKey`'s `WORK_QUEUE_ITEM`).
///
/// # Invariants
/// - For `UserMode` callers, `ptr` is always null.
/// - For `KernelMode` callers, `ptr` is null or satisfies the NT kernel-mode
///   service contract for `*mut T`.
pub(crate) struct KernelOnlyPtr<T> {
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
    pub(in crate::syscall) unsafe fn new(ptr: *mut T, mode: PreviousMode) -> Self {
        Self {
            ptr: if mode.is_user() {
                core::ptr::null_mut()
            } else {
                ptr
            },
        }
    }

    /// Return the validated kernel pointer if non-null (always `None` for `UserMode`).
    #[inline(always)]
    pub(crate) const fn as_kernel_ptr(self) -> Option<*mut T> {
        if self.ptr.is_null() {
            None
        } else {
            Some(self.ptr)
        }
    }
}

/// Variable-extent caller header layout.
///
/// Implemented for self-describing NT header structs (`PORT_MESSAGE`,
/// `ALPC_MESSAGE_ATTRIBUTES`) whose syscall ABI contract guarantees caller
/// memory extends to `Self::extent(&hdr)` bytes beyond `size_of::<Self>()`.
///
/// # Safety
/// `extent` must match the Windows NT ABI extent guaranteed by the service
/// contract for `Self`.
pub(crate) unsafe trait CallerLayout: FromBytes {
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
/// `S`, statically type-checked by [`nested_in!`](crate::nested_in).
///
/// # Invariants
/// - `extract` projects a real pointer field of `S` whose target satisfies the
///   caller's `PreviousMode` contract for reading `U`.
pub(crate) struct Field<S, U> {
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
    pub(in crate::syscall) const unsafe fn new(extract: fn(&S) -> *const U) -> Self {
        Self { extract }
    }
}

/// Typed self-delimited security pointer (`PSID` / `PACL` / `PSECURITY_DESCRIPTOR`)
/// inside struct `S`, statically type-checked by
/// [`nested_self_delimited!`](crate::nested_self_delimited).
///
/// # Invariants
/// - `extract` projects a real `PSID`, `PACL`, or `PSECURITY_DESCRIPTOR`
///   pointer field of `S`.
pub(crate) struct SelfDelimitedField<S> {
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
    pub(in crate::syscall) const unsafe fn new(extract: fn(&S) -> *const u8) -> Self {
        Self { extract }
    }
}

/// Safe projection from a captured struct pointer field (`*const U`, `*mut U`,
/// or `UserVa`) to a `*const U` for [`Field`].
pub(crate) trait FieldPtr<U> {
    /// Convert the captured field value into a `*const U`.
    fn into_field_ptr(self) -> *const U;
}

impl<U> FieldPtr<U> for *const U {
    #[inline(always)]
    fn into_field_ptr(self) -> *const U {
        self
    }
}

impl<U> FieldPtr<U> for *mut U {
    #[inline(always)]
    fn into_field_ptr(self) -> *const U {
        self.cast_const()
    }
}

impl<U> FieldPtr<U> for UserVa {
    #[inline(always)]
    fn into_field_ptr(self) -> *const U {
        self.as_ptr()
    }
}

/// Declare a compile-time type-checked [`Field<S, U>`] for a `*const U`,
/// `*mut U`, or `UserVa` struct field.
#[macro_export]
macro_rules! nested_in {
    ($S:ty, $f:ident : *const $U:ty) => {{
        const _: fn(&$S) -> *const $U = |s| s.$f;
        $crate::nested_in!(@build $S, $f, $U)
    }};
    ($S:ty, $f:ident : *mut $U:ty) => {{
        const _: fn(&$S) -> *mut $U = |s| s.$f;
        $crate::nested_in!(@build $S, $f, $U)
    }};
    ($S:ty, $f:ident : UserVa => $U:ty) => {{
        const _: fn(&$S) -> $crate::syscall::capture::UserVa = |s| s.$f;
        $crate::nested_in!(@build $S, $f, $U)
    }};
    (@build $S:ty, $f:ident, $U:ty) => {{
        // SAFETY: statically verified to project `S.$f` with exact field type above.
        unsafe {
            $crate::syscall::capture::Field::<$S, $U>::new(|s: &$S| {
                $crate::syscall::capture::FieldPtr::<$U>::into_field_ptr(s.$f)
            })
        }
    }};
}

/// Declare a compile-time type-checked [`SelfDelimitedField<S>`] for a
/// `*mut c_void` / `*const u8` security pointer field.
#[macro_export]
macro_rules! nested_self_delimited {
    ($S:ty, $f:ident) => {{
        // SAFETY: statically verified to project security pointer field `S.$f`.
        unsafe {
            $crate::syscall::capture::SelfDelimitedField::<$S>::new(|s: &$S| s.$f.cast::<u8>())
        }
    }};
}

/// Pre-declared typed field tokens for standard `nk_ntabi` structures so
/// `#![deny(unsafe_code)]` service modules can project nested caller pointers
/// from a [`Captured<T>`] snapshot with zero `unsafe`.
pub(crate) mod fields {
    use super::{Field, SelfDelimitedField};

    /// `SID_AND_ATTRIBUTES.Sid` (`PSID`).
    pub(crate) const SID_AND_ATTRIBUTES_SID: SelfDelimitedField<nk_ntabi::se::SID_AND_ATTRIBUTES> =
        crate::nested_self_delimited!(nk_ntabi::se::SID_AND_ATTRIBUTES, Sid);

    /// `TOKEN_OWNER.Owner` (`PSID`).
    pub(crate) const TOKEN_OWNER_SID: SelfDelimitedField<nk_ntabi::se::TOKEN_OWNER> =
        crate::nested_self_delimited!(nk_ntabi::se::TOKEN_OWNER, Owner);

    /// `TOKEN_PRIMARY_GROUP.PrimaryGroup` (`PSID`).
    pub(crate) const TOKEN_PRIMARY_GROUP_SID: SelfDelimitedField<
        nk_ntabi::se::TOKEN_PRIMARY_GROUP,
    > = crate::nested_self_delimited!(nk_ntabi::se::TOKEN_PRIMARY_GROUP, PrimaryGroup);

    /// `TOKEN_DEFAULT_DACL.DefaultDacl` (`PACL`).
    pub(crate) const TOKEN_DEFAULT_DACL_ACL: SelfDelimitedField<nk_ntabi::se::TOKEN_DEFAULT_DACL> =
        crate::nested_self_delimited!(nk_ntabi::se::TOKEN_DEFAULT_DACL, DefaultDacl);

    /// `ALPC_SECURITY_ATTR.QoS` (`*mut SECURITY_QUALITY_OF_SERVICE`).
    pub(crate) const ALPC_SECURITY_ATTR_QOS: Field<
        nk_ntabi::alpc::ALPC_SECURITY_ATTR,
        nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE,
    > = crate::nested_in!(
        nk_ntabi::alpc::ALPC_SECURITY_ATTR,
        QoS: UserVa => nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE
    );
}

/// A value `T` captured ONCE from caller memory, bound to the [`Requestor<'s>`]
/// it was captured under so nested pointers embedded inside `T` are projected
/// directly from this snapshot under the original caller's `PreviousMode`
/// without a second fetch or mode confusion.
///
/// # Invariants
/// `val` was captured once under `rq`; every nested handle projected from
/// `self` inherits `self.rq` rather than accepting an arbitrary requestor.
pub(crate) struct Captured<'s, T> {
    val: T,
    rq: &'s Requestor<'s>,
}

impl<'s, T> Captured<'s, T> {
    /// Extract the captured value by move.
    #[inline(always)]
    pub(crate) fn into_inner(self) -> T {
        self.val
    }

    /// Project a typed read-only nested pointer field into a scoped [`UserIn<'s, U>`].
    #[inline(always)]
    pub(crate) fn nested_user_in<U>(&self, field: Field<T, U>) -> UserIn<'s, U> {
        UserIn {
            ptr: (field.extract)(&self.val),
            rq: self.rq,
        }
    }

    /// Project a typed self-delimited security pointer into a scoped [`UserSelfDelimited<'s>`].
    #[inline(always)]
    pub(crate) fn nested_user_self_delimited(
        &self,
        field: SelfDelimitedField<T>,
    ) -> UserSelfDelimited<'s> {
        UserSelfDelimited {
            ptr: (field.extract)(&self.val),
            rq: self.rq,
        }
    }
}

impl<T> core::ops::Deref for Captured<'_, T> {
    type Target = T;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.val
    }
}

/// A deferred user-mode output pointer bound to its owning process.
///
/// Created via [`UserOut::defer`] for asynchronous user-mode completion paths
/// (such as `NtNotifyChangeKey` and async I/O `IO_STATUS_BLOCK` completion);
/// holds an [`ObRef<Process>`] so the target address space remains valid until
/// completion attaches and fault-copies.
pub(crate) struct DeferredUserOut<T> {
    va: UserVa,
    process: crate::object::object::ObRef<crate::process::process::Process>,
    _marker: PhantomData<fn(T)>,
}

/// Asynchronous I/O `IO_STATUS_BLOCK` completion target, preserving
/// [`DeferredUserOut<IO_STATUS_BLOCK>`] ownership for user-mode callers and
/// a raw kernel pointer for kernel-mode callers.
pub(crate) enum DeferredIosb {
    /// User-mode caller: `deferred` is `Some` iff the caller supplied a valid
    /// user-range `IO_STATUS_BLOCK` address; `raw` is preserved solely for the
    /// ABI `IRP.UserIosb` slot and `NtCancelIoFileEx` address matching.
    User {
        deferred: Option<DeferredUserOut<IO_STATUS_BLOCK>>,
        raw: *mut IO_STATUS_BLOCK,
    },
    /// Kernel-mode caller pointer (written directly on completion).
    Kernel(*mut IO_STATUS_BLOCK),
}

impl DeferredIosb {
    /// Construct a kernel-mode `DeferredIosb` from a raw kernel pointer.
    #[cfg(feature = "selftest")]
    #[inline]
    pub(crate) const fn from_kernel(ptr: *mut IO_STATUS_BLOCK) -> Self {
        Self::Kernel(ptr)
    }

    /// Construct a user-mode `DeferredIosb` from a raw user pointer and
    /// [`crate::process::process::CurrentProcess`] capability (for selftests).
    #[cfg(feature = "selftest")]
    #[inline]
    pub(crate) fn from_user_raw(
        raw: *mut IO_STATUS_BLOCK,
        process: &crate::process::process::CurrentProcess,
    ) -> Self {
        let deferred = (!raw.is_null())
            .then(|| crate::memory::user::UserRange::new(raw.addr(), size_of::<IO_STATUS_BLOCK>()))
            .flatten()
            .map(|_| DeferredUserOut {
                va: UserVa::from_usize(raw.addr()),
                process: process.reference(),
                _marker: PhantomData,
            });
        Self::User { deferred, raw }
    }

    /// Raw pointer value for the ABI `IRP.UserIosb` slot and cancel matching.
    #[inline]
    pub(crate) fn raw_abi_ptr(&self) -> *mut IO_STATUS_BLOCK {
        match *self {
            Self::User { raw, .. } | Self::Kernel(raw) => raw,
        }
    }

    /// Extract any validated user-mode [`DeferredUserOut<IO_STATUS_BLOCK>`].
    #[inline]
    pub(crate) fn into_user(self) -> Option<DeferredUserOut<IO_STATUS_BLOCK>> {
        match self {
            Self::User { deferred, .. } => deferred,
            Self::Kernel(_) => None,
        }
    }
}

/// A validated user-mode byte range bound to its owning process for
/// cross-process / asynchronous delivery (e.g. ETW real-time consumers).
///
/// Every access validates its subrange against the captured [`user::UserRange`]
/// and operates on the owning process via `mm::vm` fault-protected helpers.
#[derive(Clone)]
pub(crate) struct DeferredUserRange {
    range: user::UserRange,
    process: crate::object::object::ObRef<crate::process::process::Process>,
}

impl DeferredUserRange {
    /// Validate alignment and user-space bounds `[va, va + len)` and bind the
    /// range to `process`.
    pub(crate) fn new(
        va: UserVa,
        len: usize,
        align: usize,
        process: &crate::process::process::CurrentProcess,
    ) -> Result<Self, NtError> {
        let mask = align
            .checked_sub(1)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        if !align.is_power_of_two() || va.is_null() || (va.addr() & mask) != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let range = user::UserRange::new(va.addr(), len)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        Ok(Self {
            range,
            process: process.reference(),
        })
    }

    /// Total validated byte length of this range.
    #[inline]
    pub(crate) const fn len(&self) -> usize {
        self.range.len()
    }

    /// User virtual address at `offset` within this range (bounds-checked).
    #[inline]
    pub(crate) fn va_at(&self, offset: usize) -> Option<u64> {
        let sub = self.range.subrange(offset, 1)?;
        Some(sub.start() as u64)
    }

    /// Fault-protected cross-process read of `dst.len()` bytes at `offset`.
    pub(crate) fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), NtError> {
        let sub = self
            .range
            .subrange(offset, dst.len())
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        crate::memory::vm::read_process_bytes(&self.process, sub.start() as u64, dst)
    }

    /// Fault-protected cross-process write of `src` at `offset`.
    pub(crate) fn write_bytes(&self, offset: usize, src: &[u8]) -> Result<(), NtError> {
        let sub = self
            .range
            .subrange(offset, src.len())
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        crate::memory::vm::write_process_bytes(&self.process, sub.start() as u64, src)
    }

    /// Commit `[offset, offset + len)` within the owning process's address space.
    pub(crate) fn commit(&self, offset: usize, len: usize) -> Result<(), NtError> {
        let sub = self
            .range
            .subrange(offset, len)
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        crate::memory::vm::commit_process_range(&self.process, sub.start() as u64, len as u64)
    }

    /// Atomic bitwise OR of a 4-byte aligned `u32` at `offset`.
    pub(crate) fn atomic_or_u32(&self, offset: usize, mask: u32) -> Result<u32, NtError> {
        let sub = self
            .range
            .subrange(offset, size_of::<u32>())
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        if sub.start() & 3 != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_DATATYPE_MISALIGNMENT));
        }
        crate::memory::vm::atomic_or_u32(&self.process, sub.start() as u64, mask)
    }

    /// Atomic bitwise AND of a 4-byte aligned `u32` at `offset`.
    pub(crate) fn atomic_and_u32(&self, offset: usize, mask: u32) -> Result<u32, NtError> {
        let sub = self
            .range
            .subrange(offset, size_of::<u32>())
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        if sub.start() & 3 != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_DATATYPE_MISALIGNMENT));
        }
        crate::memory::vm::atomic_and_u32(&self.process, sub.start() as u64, mask)
    }

    /// Atomic increment of a 4-byte aligned `u32` at `offset`.
    pub(crate) fn atomic_inc_u32(&self, offset: usize) -> Result<u32, NtError> {
        let sub = self
            .range
            .subrange(offset, size_of::<u32>())
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        if sub.start() & 3 != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_DATATYPE_MISALIGNMENT));
        }
        crate::memory::vm::atomic_inc_u32(&self.process, sub.start() as u64)
    }

    /// Atomic SLIST push of `entry_va` into an 8-byte aligned `u64` head at `offset`.
    pub(crate) fn atomic_push_slist_u64(
        &self,
        offset: usize,
        entry_va: u64,
    ) -> Result<u64, NtError> {
        let sub = self
            .range
            .subrange(offset, size_of::<u64>())
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        if sub.start() & 7 != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_DATATYPE_MISALIGNMENT));
        }
        crate::memory::vm::atomic_push_slist_u64(&self.process, sub.start() as u64, entry_va)
    }
}

/// Scoped user-half accessor for kernel routines that read or write user-mode
/// virtual addresses inside the current or an attached user process (such as
/// TEB TLS slots or deferred user-mode completion blocks).
///
/// Every handle yielded by `UserHalf` is unconditionally bound to
/// `PreviousMode::User`, so addresses are always probed against
/// `USER_PROBE_ADDRESS` and fault-copied through `mm::user::copy`.
/// Accesses while attached to a foreign process require [`Self::attached`]
/// carrying an [`crate::process::process::Attached`] witness.
pub(crate) struct UserHalf<'a> {
    rq: Requestor<'a>,
}

impl UserHalf<'static> {
    /// Construct a `UserHalf` accessor bound to `PreviousMode::User` in the
    /// current unattached process (`ApcStateIndex == 0`).
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self {
            rq: Requestor::user(),
        }
    }
}

impl<'a> UserHalf<'a> {
    /// Construct a `UserHalf` accessor bound to the attached process witnessed
    /// by `att`.
    #[inline(always)]
    pub(crate) fn attached(att: &'a crate::process::process::Attached<'_>) -> Self {
        Self {
            rq: Requestor {
                mode: PreviousMode::User,
                entry_process: core::ptr::from_ref(att.process()).addr(),
                _scope: PhantomData,
                _not_send_sync: PhantomData,
            },
        }
    }

    #[inline(always)]
    fn va_mut<T>(va: usize) -> *mut T {
        core::ptr::with_exposed_provenance_mut(va)
    }

    /// Scoped single-fetch read handle for user virtual address `va`.
    #[inline(always)]
    pub(crate) fn user_in<T>(&self, va: usize) -> UserIn<'_, T> {
        UserIn {
            ptr: Self::va_mut::<T>(va).cast_const(),
            rq: &self.rq,
        }
    }

    /// Scoped write handle for user virtual address `va`.
    #[inline(always)]
    pub(crate) fn user_out<T>(&self, va: usize) -> UserOut<'_, T> {
        UserOut {
            ptr: Self::va_mut::<T>(va),
            rq: &self.rq,
        }
    }

    /// Scoped read buffer for user virtual address range `[va, va + len)`.
    #[inline(always)]
    pub(crate) fn user_in_buf(&self, va: usize, len: usize) -> UserInBuf<'_> {
        UserInBuf {
            ptr: Self::va_mut::<u8>(va).cast_const(),
            len: Ok(len),
            rq: &self.rq,
        }
    }

    /// Scoped write buffer for user virtual address range `[va, va + len)`.
    #[inline(always)]
    pub(crate) fn user_out_buf(&self, va: usize, len: usize) -> UserOutBuf<'_> {
        UserOutBuf {
            ptr: Self::va_mut::<u8>(va),
            len: Ok(len),
            rq: &self.rq,
        }
    }
}

impl DeferredUserOut<IO_STATUS_BLOCK> {
    /// Fault-copy `iosb` with zeroed inter-field padding while already running
    /// in `self.process()`'s address space (directly when unattached, or under
    /// an [`crate::process::process::Attached`] witness).
    pub(crate) fn write_iosb_in_context(
        self,
        iosb: IO_STATUS_BLOCK,
        att: Option<&crate::process::process::Attached<'_>>,
    ) -> Result<(), NtError> {
        match att {
            Some(a) => UserHalf::attached(a)
                .user_out(self.va.addr())
                .write_iosb(iosb),
            None => UserHalf::new().user_out(self.va.addr()).write_iosb(iosb),
        }
    }

    /// Attach to the owning process (if not already current) and fault-copy
    /// `iosb` with zeroed inter-field padding to the deferred user address.
    pub(crate) fn complete_iosb(self, iosb: IO_STATUS_BLOCK) -> Result<(), NtError> {
        if crate::process::process::in_address_space(&self.process) {
            UserHalf::new().user_out(self.va.addr()).write_iosb(iosb)
        } else {
            crate::process::process::with_attached_process(&self.process, |att| {
                UserHalf::attached(att)
                    .user_out(self.va.addr())
                    .write_iosb(iosb)
            })
        }
    }
}

// ---- Scoped, non-Copy consuming User*<'s> handles ----

/// Scoped, non-`Copy`, single-fetch read-only caller pointer tied to a syscall
/// [`Requestor`] lifetime.
///
/// Every read method consumes `self`, preventing double-fetch TOCTOU bugs at
/// compile time, and the `'s` borrow of [`Requestor`] prevents the handle from
/// escaping the syscall frame.
///
/// # Invariants
/// - `rq` carries the caller's entry `PreviousMode` and address space.
/// - For `KernelMode`, `ptr` is null or readable as `T` per the caller's
///   kernel-mode contract; for `UserMode`, every access goes through
///   range-checked, fault-protected user copy.
#[must_use = "UserIn handle must be consumed or explicitly documented as ignored"]
pub(crate) struct UserIn<'s, T> {
    ptr: *const T,
    rq: &'s Requestor<'s>,
}

impl<'s, T> UserIn<'s, T> {
    /// Wrap a raw caller input pointer bound to `rq`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for reading `T` (and any
    /// nested pointers inside `T` must satisfy their `KernelMode` contracts).
    #[inline(always)]
    pub(in crate::syscall) unsafe fn new(ptr: *const T, rq: &'s Requestor<'s>) -> Self {
        Self { ptr, rq }
    }

    /// Explicitly acknowledge that this optional/unused input pointer is
    /// intentionally not read by this service.
    #[inline(always)]
    pub(crate) const fn ignore(self, _reason: &'static str) {}

    /// Construct a null `UserIn<'s, T>` bound to `rq`.
    #[inline(always)]
    pub(crate) const fn null(rq: &'s Requestor<'s>) -> Self {
        Self {
            ptr: core::ptr::null(),
            rq,
        }
    }

    #[inline(always)]
    pub(crate) fn is_null(&self) -> bool {
        self.ptr.is_null()
    }
}

impl<'s, T: FromBytes> UserIn<'s, T> {
    /// Consuming single-fetch read of `T` from caller memory.
    #[inline]
    pub(crate) fn read(self) -> Result<T, NtError> {
        let mode = self.rq.access_mode()?;
        // SAFETY: `UserIn` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { read(self.ptr, mode) }
    }

    /// Consuming single-fetch read of an optional `T` (`Ok(None)` when null).
    #[inline]
    pub(crate) fn read_opt(self) -> Result<Option<T>, NtError> {
        if self.ptr.is_null() {
            Ok(None)
        } else {
            self.read().map(Some)
        }
    }
}

impl<'s> UserIn<'s, UNICODE_STRING> {
    /// Consuming capture of a caller `UNICODE_STRING` into owned UTF-16 code units.
    #[inline]
    pub(crate) fn capture_unicode_string(self) -> Result<Vec<u16>, NtError> {
        let mode = self.rq.access_mode()?;
        // SAFETY: `UserIn` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { capture_unicode_string(self.ptr, mode) }
    }

    /// Consuming capture of an optional `UNICODE_STRING` (`Ok(None)` when null).
    #[inline]
    pub(crate) fn capture_unicode_string_opt(self) -> Result<Option<Vec<u16>>, NtError> {
        if self.ptr.is_null() {
            Ok(None)
        } else {
            self.capture_unicode_string().map(Some)
        }
    }

    /// Consuming capture of a `NtCreateSymbolicLinkObject` target
    /// `UNICODE_STRING`, returning `(units, maximum_length)` and validating
    /// `Length % 2 == 0`, `Length <= MaximumLength`, `MaximumLength > 0`, and
    /// non-null `Buffer` (`STATUS_INVALID_PARAMETER` otherwise; null
    /// `UNICODE_STRING` pointer returns `STATUS_ACCESS_VIOLATION`).
    #[inline]
    pub(crate) fn capture_symbolic_link_target(self) -> Result<(Vec<u16>, u16), NtError> {
        let mode = self.rq.access_mode()?;
        if self.ptr.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        // SAFETY: `UserIn` invariant for kernel; probes and fault-copies for user.
        let header = unsafe { ddi::read(self.ptr, mode) }?;
        if (header.Length & 1) != 0
            || header.Length > header.MaximumLength
            || header.MaximumLength == 0
            || header.Buffer.is_null()
        {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let units = usize::from(header.Length >> 1);
        if units == 0 {
            return Ok((Vec::new(), header.MaximumLength));
        }
        if mode.is_user() {
            probe::check_unicode_string(
                header.Length,
                header.MaximumLength,
                header.Buffer.addr() as u64,
                USER_PROBE_ADDRESS,
            )
            .map_err(map_probe)?;
        }
        let byte_len = units
            .checked_mul(2)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        let mut out = Vec::new();
        if out.try_reserve_exact(units).is_err() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        out.resize(units, 0);
        // SAFETY: `out` holds `byte_len` writable bytes; `copy_from_caller_raw`
        // routes any `< USER_PROBE_ADDRESS` buffer through `nk_fault_copy`.
        unsafe {
            copy_from_caller_raw(
                out.as_mut_ptr().cast::<u8>(),
                header.Buffer.cast::<u8>(),
                byte_len,
                mode,
            )
        }?;
        Ok((out, header.MaximumLength))
    }
}

impl<'s> UserIn<'s, OBJECT_ATTRIBUTES> {
    /// Consuming capture of an optional `OBJECT_ATTRIBUTES` into owned kernel storage.
    #[inline]
    pub(crate) fn capture_oa(self) -> Result<Option<CapturedObjectAttributes>, NtError> {
        let mode = self.rq.access_mode()?;
        // SAFETY: `UserIn` invariant for kernel; probes/fault-copies for user.
        unsafe { capture_object_attributes(self.ptr, mode) }
    }
}

impl<'s> UserIn<'s, nk_ntabi::alpc::PORT_MESSAGE> {
    /// Consuming single-fetch capture of a caller `PORT_MESSAGE` header plus its
    /// trailing payload bytes (`DataLength` clamped to both `CallerLayout::extent`
    /// and `max_data`).
    #[inline]
    pub(crate) fn capture_port_message(
        self,
        max_data: usize,
    ) -> Result<(nk_ntabi::alpc::PORT_MESSAGE, Vec<u8>), NtError> {
        let mode = self.rq.access_mode()?;
        let ptr = self.ptr;
        let hdr = self.read()?;
        let avail_data = <nk_ntabi::alpc::PORT_MESSAGE as CallerLayout>::extent(&hdr)
            .saturating_sub(size_of::<nk_ntabi::alpc::PORT_MESSAGE>());
        let data_len = usize::from(hdr.DataLength).min(avail_data).min(max_data);
        let payload = if data_len > 0 {
            let p = ptr
                .cast::<u8>()
                .wrapping_add(size_of::<nk_ntabi::alpc::PORT_MESSAGE>());
            // SAFETY: caller supplied a `PORT_MESSAGE` whose `CallerLayout::extent`
            // covers `size_of::<PORT_MESSAGE>() + data_len` bytes.
            unsafe { capture_bytes(p, data_len, mode) }?
        } else {
            Vec::new()
        };
        Ok((hdr, payload))
    }
}

/// Scoped, non-`Copy` write-only caller pointer tied to a syscall [`Requestor`]
/// lifetime.
///
/// # Invariants
/// - `rq` carries the caller's entry `PreviousMode` and address space.
/// - For `KernelMode`, `ptr` is null or writable as `T`; for `UserMode`, every
///   write goes through range-checked, fault-protected user copy.
#[must_use = "UserOut handle must be written or explicitly documented as ignored"]
pub(crate) struct UserOut<'s, T> {
    ptr: *mut T,
    rq: &'s Requestor<'s>,
}

impl<'s, T> UserOut<'s, T> {
    /// Wrap a raw caller output pointer bound to `rq`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for writing `T`.
    #[inline(always)]
    pub(in crate::syscall) unsafe fn new(ptr: *mut T, rq: &'s Requestor<'s>) -> Self {
        Self { ptr, rq }
    }

    /// Explicitly acknowledge that this optional/unused output pointer is
    /// intentionally not written by this service.
    #[inline(always)]
    pub(crate) const fn ignore(self, _reason: &'static str) {}

    #[inline(always)]
    pub(crate) fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub(crate) fn addr(&self) -> usize {
        self.ptr.addr()
    }

    /// Probe `[self, self + size_of::<T>())` for writing with alignment `align`.
    #[inline]
    pub(crate) fn probe_write(&self, align: usize) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        if self.ptr.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        probe_write(self.ptr.addr(), size_of::<T>(), align, mode)
    }

    /// Probe `[self, self + size_of::<T>())` for reading with alignment `align`.
    #[inline]
    pub(crate) fn probe_read(&self, align: usize) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        if self.ptr.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        probe_read(self.ptr.addr(), size_of::<T>(), align, mode)
    }

    /// Promote this output slot into a [`DeferredUserOut<T>`] bound to
    /// `process` for asynchronous completion outside the syscall frame (`None`
    /// for kernel mode, null, or out-of-range user addresses).
    #[inline]
    pub(crate) fn defer(
        self,
        process: &crate::process::process::CurrentProcess,
    ) -> Option<DeferredUserOut<T>> {
        if !self.rq.is_user() || self.ptr.is_null() {
            return None;
        }
        let va = self.ptr.addr();
        user::UserRange::new(va, size_of::<T>())?;
        Some(DeferredUserOut {
            va: UserVa::from_usize(va),
            process: process.reference(),
            _marker: PhantomData,
        })
    }
}

impl<'s, T: IntoBytes> UserOut<'s, T> {
    /// Consuming fault-protected write of `value` to caller memory.
    #[inline]
    pub(crate) fn write(self, value: T) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        // SAFETY: `UserOut` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { write(self.ptr, value, mode) }
    }

    /// Consuming fault-protected write if non-null (`Ok(())` when null).
    #[inline]
    pub(crate) fn write_opt(self, value: T) -> Result<(), NtError> {
        if self.ptr.is_null() {
            Ok(())
        } else {
            self.write(value)
        }
    }
}

impl crate::object::handle::PendingHandle {
    /// Copy the reserved handle value out to `out` FIRST, and only publish the
    /// handle into the table after copy-out succeeds. If `out.write` fails,
    /// `self` drops and cancels the reservation without ever publishing a handle.
    #[inline]
    pub(crate) fn publish_to(self, out: UserOut<'_, nk_ntabi::ob::Handle>) -> Result<(), NtError> {
        let handle = self.handle();
        out.write(handle).and_then(|()| self.publish().map(|_| ()))
    }

    /// As [`Self::publish_to`], allowing a null optional `out` pointer.
    #[inline]
    pub(crate) fn publish_to_opt(
        self,
        out: UserOut<'_, nk_ntabi::ob::Handle>,
    ) -> Result<(), NtError> {
        let handle = self.handle();
        out.write_opt(handle)
            .and_then(|()| self.publish().map(|_| ()))
    }
}

impl<'s> UserOut<'s, IO_STATUS_BLOCK> {
    /// Fault-protected write of `IO_STATUS_BLOCK`, zeroing its 4-byte inter-field padding.
    #[inline]
    pub(crate) fn write_iosb(self, value: IO_STATUS_BLOCK) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        let buf = encode_iosb(value);
        // SAFETY: `UserOut` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { copy_to_caller(self.ptr.cast::<u8>(), &buf, mode) }
    }

    /// Promote this `IO_STATUS_BLOCK` output slot into a [`DeferredIosb`] bound
    /// to `process` for asynchronous IRP completion.
    #[inline]
    pub(crate) fn into_deferred_iosb(
        self,
        process: &crate::process::process::CurrentProcess,
    ) -> DeferredIosb {
        if self.rq.is_user() {
            let raw = self.ptr;
            DeferredIosb::User {
                deferred: self.defer(process),
                raw,
            }
        } else {
            DeferredIosb::Kernel(self.ptr)
        }
    }
}

impl<'s> UserOut<'s, UNICODE_STRING> {
    /// Fault-protected write of `UNICODE_STRING`, zeroing its 4-byte inter-field padding.
    #[inline]
    pub(crate) fn write_unicode_string(self, value: UNICODE_STRING) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        let buf = encode_unicode_string(value);
        // SAFETY: `UserOut` invariant for kernel; rejects null and probes/fault-copies for user.
        unsafe { copy_to_caller(self.ptr.cast::<u8>(), &buf, mode) }
    }
}

/// Scoped, non-`Copy` write-only caller `PORT_MESSAGE` receive buffer tied to a
/// syscall [`Requestor`] lifetime.
///
/// Unlike [`UserOut<'s, T>`] (whose contract only covers `size_of::<T>()`),
/// `UserMsgOut<'s>` models a variable-length NT LPC/ALPC receive buffer whose
/// capacity is bounded by the caller's `BufferLength` (when supplied) or the
/// port's `MaxMessageLength` (when omitted). Full-message writes build a
/// capacity-bounded [`UserOutBuf<'s>`] and fail with `STATUS_BUFFER_TOO_SMALL`
/// before touching caller memory if the message does not fit.
///
/// # Invariants
/// For `KernelMode`, `ptr` is null or points to a caller-allocated
/// `PORT_MESSAGE` receive buffer writable up to the caller's `BufferLength`
/// (or the port's `MaxMessageLength` when `BufferLength` is omitted). For
/// `UserMode`, every write is probed and fault-copied through [`UserOutBuf<'s>`].
#[must_use]
pub(crate) struct UserMsgOut<'s> {
    ptr: *mut nk_ntabi::alpc::PORT_MESSAGE,
    rq: &'s Requestor<'s>,
}

impl<'s> UserMsgOut<'s> {
    /// Wrap a raw caller `PORT_MESSAGE` receive pointer bound to `rq`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or point to a writable
    /// `PORT_MESSAGE` receive buffer satisfying the NT LPC/ALPC service
    /// contract (writable up to `BufferLength` if supplied, or the port's
    /// `MaxMessageLength`).
    #[inline(always)]
    pub(in crate::syscall) unsafe fn new(
        ptr: *mut nk_ntabi::alpc::PORT_MESSAGE,
        rq: &'s Requestor<'s>,
    ) -> Self {
        Self { ptr, rq }
    }

    /// Construct a null `UserMsgOut<'s>` bound to `rq`.
    #[inline(always)]
    pub(crate) const fn null(rq: &'s Requestor<'s>) -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            rq,
        }
    }

    #[inline(always)]
    pub(crate) fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    /// Consuming, capacity-bounded fault-protected write of a `PORT_MESSAGE`
    /// header followed immediately by `payload`.
    ///
    /// Returns `STATUS_BUFFER_TOO_SMALL` without writing if
    /// `size_of::<PORT_MESSAGE>() + payload.len() > capacity`.
    #[inline]
    pub(crate) fn write_message(
        self,
        capacity: usize,
        hdr: nk_ntabi::alpc::PORT_MESSAGE,
        payload: &[u8],
    ) -> Result<(), NtError> {
        let Some(needed) = size_of::<nk_ntabi::alpc::PORT_MESSAGE>().checked_add(payload.len())
        else {
            return Err(nk_ntabi::nt_err!(STATUS_PORT_MESSAGE_TOO_LONG));
        };
        if needed > capacity {
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        let mut out_buf = UserOutBuf {
            ptr: self.ptr.cast::<u8>(),
            len: Ok(capacity),
            rq: self.rq,
        };
        out_buf.write_struct_then_tail(hdr, payload)
    }
}

/// Scoped, non-`Copy` read-write caller pointer tied to a syscall [`Requestor`]
/// lifetime.
///
/// Reading consumes `self` and yields `(value, UserOut<'s, T>)` so the caller
/// slot can be written back without ever being re-read (preventing TOCTOU).
///
/// # Invariants
/// - `rq` carries the caller's entry `PreviousMode` and address space.
/// - For `KernelMode`, `ptr` is null or readable and writable as `T`; for
///   `UserMode`, accesses go through range-checked, fault-protected user copy.
#[must_use = "UserInOut handle must be consumed or explicitly documented as ignored"]
pub(crate) struct UserInOut<'s, T> {
    ptr: *mut T,
    rq: &'s Requestor<'s>,
}

impl<'s, T> UserInOut<'s, T> {
    /// Wrap a raw caller in/out pointer bound to `rq`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for reading and writing `T`.
    #[inline(always)]
    pub(in crate::syscall) unsafe fn new(ptr: *mut T, rq: &'s Requestor<'s>) -> Self {
        Self { ptr, rq }
    }

    /// Construct a null `UserInOut<'s, T>` bound to `rq`.
    #[inline(always)]
    pub(crate) const fn null(rq: &'s Requestor<'s>) -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            rq,
        }
    }

    #[inline(always)]
    pub(crate) fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    /// Downgrade into a write-only [`UserOut<'s, T>`] without reading.
    #[inline(always)]
    pub(crate) fn into_out(self) -> UserOut<'s, T> {
        UserOut {
            ptr: self.ptr,
            rq: self.rq,
        }
    }
}

impl<'s, T: FromBytes> UserInOut<'s, T> {
    /// Consuming single-fetch read returning `(value, write_only_out)`.
    #[inline]
    pub(crate) fn read_for_write(self) -> Result<(T, UserOut<'s, T>), NtError> {
        let mode = self.rq.access_mode()?;
        // SAFETY: `UserInOut` invariant for kernel; rejects null and probes/fault-copies for user.
        let val = unsafe { read(self.ptr, mode) }?;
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
    pub(crate) fn read_opt_for_write(self) -> Result<(Option<T>, UserOut<'s, T>), NtError> {
        let out = UserOut {
            ptr: self.ptr,
            rq: self.rq,
        };
        if self.ptr.is_null() {
            Ok((None, out))
        } else {
            let mode = self.rq.access_mode()?;
            // SAFETY: `UserInOut` invariant for kernel; probes/fault-copies for user.
            let val = unsafe { read(self.ptr, mode) }?;
            Ok((Some(val), out))
        }
    }

    /// Consuming single-fetch capture into [`Captured<'s, T>`] returning `(captured, write_only_out)`.
    #[inline]
    pub(crate) fn capture_for_write(self) -> Result<(Captured<'s, T>, UserOut<'s, T>), NtError> {
        let rq = self.rq;
        let (val, out) = self.read_for_write()?;
        Ok((Captured { val, rq }, out))
    }

    /// Consuming single-fetch read when no write-back is needed.
    #[inline]
    pub(crate) fn read(self) -> Result<T, NtError> {
        self.read_for_write().map(|(v, _)| v)
    }
}

/// Write-back handle for `NtGetContextThread`, covering both the legacy
/// `CONTEXT` and (when `CONTEXT_XSTATE` is requested) the `XSAVE_AREA_HEADER`
/// and optional AVX `YMMH` region located through `CONTEXT_EX`.
#[must_use]
pub(crate) struct CapturedContextOut<'s> {
    legacy: UserOut<'s, crate::arch::seh::Context>,
    xstate_hdr: Option<UserOut<'s, nk_ntabi::seh::x64::XSAVE_AREA_HEADER>>,
    xstate_avx: Option<UserOutBuf<'s>>,
}

impl<'s> CapturedContextOut<'s> {
    /// Write back the captured `CONTEXT` and any extended XState region.
    pub(crate) fn write(
        self,
        context: crate::arch::seh::Context,
        xstate: Option<&crate::arch::ContextXState>,
    ) -> Result<(), NtError> {
        self.legacy.write(context)?;
        if let (Some(hdr_out), Some(xs)) = (self.xstate_hdr, xstate) {
            let hdr = nk_ntabi::seh::x64::XSAVE_AREA_HEADER {
                Mask: xs.mask(),
                CompactionMask: 0,
                Reserved2: [0; 6],
            };
            hdr_out.write(hdr)?;
            if (xs.mask() & nk_ntabi::ke::XSTATE_MASK_AVX) != 0
                && let Some(mut avx_out) = self.xstate_avx
            {
                avx_out.copy_from_slice(xs.avx_bytes())?;
            }
        }
        Ok(())
    }
}

/// Validate the `CONTEXT_EX` descriptor immediately following `ctx_ptr` and
/// capture its `XSAVE_AREA_HEADER` (plus AVX `YMMH` input bytes when
/// `copy_avx_in` is true).
///
/// # Safety
/// For `KernelMode`, `ctx_ptr` must point to a valid `CONTEXT` followed by a
/// valid `CONTEXT_EX` whose `XState` chunk is readable (and writable if used
/// for output). For `UserMode`, every access is range-checked and fault-copied.
unsafe fn capture_xstate_after_context<'s>(
    ctx_ptr: *mut crate::arch::seh::Context,
    rq: &'s Requestor<'s>,
    copy_avx_in: bool,
) -> Result<
    (
        crate::arch::ContextXState,
        UserOut<'s, nk_ntabi::seh::x64::XSAVE_AREA_HEADER>,
        Option<UserOutBuf<'s>>,
    ),
    NtError,
> {
    use nk_ntabi::seh::x64::{CONTEXT_EX, XSAVE_AREA_HEADER};

    let mode = rq.access_mode()?;
    let ctx_size = size_of::<crate::arch::seh::Context>();
    let ex_ptr = ctx_ptr.wrapping_byte_add(ctx_size).cast::<CONTEXT_EX>();
    // SAFETY: kernel callers satisfy the `CONTEXT_EX` contract; user pointers are probed/fault-copied.
    let ex = unsafe { read(ex_ptr, mode) }?;

    let ctx_size_i64 = i64::try_from(ctx_size).unwrap_or(i64::MAX);
    let all_off = i64::from(ex.All.Offset);
    let all_len = i64::from(ex.All.Length);
    let leg_off = i64::from(ex.Legacy.Offset);
    let leg_len = i64::from(ex.Legacy.Length);
    let xs_off = i64::from(ex.XState.Offset);
    let xs_len = i64::from(ex.XState.Length);

    let chunk_in_all = |off: i64, len: i64| -> bool {
        off >= all_off
            && off
                .checked_sub(all_off)
                .and_then(|rel| rel.checked_add(len))
                .is_some_and(|end| end <= all_len)
    };
    let neg_ctx_size = ctx_size_i64
        .checked_neg()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let ex_size_i64 = size_of::<CONTEXT_EX>() as i64;
    if leg_off != neg_ctx_size
        || leg_len < ctx_size_i64
        || !chunk_in_all(leg_off, leg_len)
        || !chunk_in_all(0, ex_size_i64)
        || xs_off < ex_size_i64
        || xs_len < size_of::<XSAVE_AREA_HEADER>() as i64
        || !chunk_in_all(xs_off, xs_len)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }

    let xs_len_usize = usize::try_from(ex.XState.Length)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let ex_addr = ex_ptr.addr();
    let xs_addr_i128 = (ex_addr as i128)
        .checked_add(i128::from(ex.XState.Offset))
        .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    let xs_addr =
        usize::try_from(xs_addr_i128).map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    if xs_addr == 0 || xs_addr.checked_add(xs_len_usize).is_none() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    if mode.is_user() && user::UserRange::new(xs_addr, xs_len_usize).is_none() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }

    let xs_ptr = ex_ptr
        .cast::<u8>()
        .wrapping_byte_offset(ex.XState.Offset as isize);
    let hdr_ptr = xs_ptr.cast::<XSAVE_AREA_HEADER>();
    // SAFETY: validated `xs_addr..xs_addr+xs_len_usize` above; user mode uses fault-copy.
    let hdr = unsafe { read(hdr_ptr, mode) }?;
    if hdr.CompactionMask != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }

    let avx_bounds = crate::arch::xstate_avx_chunk_bounds();
    let has_avx_room = avx_bounds.is_some_and(|(off, sz)| xs_len_usize >= off.saturating_add(sz));
    if copy_avx_in
        && (hdr.Mask & nk_ntabi::ke::XSTATE_MASK_AVX) != 0
        && avx_bounds.is_some()
        && !has_avx_room
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let mut xs = crate::arch::ContextXState::new(hdr.Mask, has_avx_room);
    let mut avx_out = None;
    if has_avx_room && let Some((off, sz)) = avx_bounds {
        let avx_ptr = xs_ptr.wrapping_byte_add(off);
        if copy_avx_in && (hdr.Mask & nk_ntabi::ke::XSTATE_MASK_AVX) != 0 {
            UserInBuf {
                ptr: avx_ptr.cast_const(),
                len: Ok(sz),
                rq,
            }
            .copy_to_slice(xs.avx_bytes_mut())?;
        }
        avx_out = Some(UserOutBuf {
            ptr: avx_ptr,
            len: Ok(sz),
            rq,
        });
    }
    Ok((xs, UserOut { ptr: hdr_ptr, rq }, avx_out))
}

impl<'s> UserInOut<'s, crate::arch::seh::Context> {
    /// Capture a caller's `CONTEXT` and (when `CONTEXT_XSTATE` is requested)
    /// the following `CONTEXT_EX` + `XSAVE_AREA_HEADER` for `NtGetContextThread`.
    pub(crate) fn capture_context_ex(
        self,
    ) -> Result<
        (
            crate::arch::seh::Context,
            Option<crate::arch::ContextXState>,
            CapturedContextOut<'s>,
        ),
        NtError,
    > {
        let ptr = self.ptr;
        let rq = self.rq;
        let (ctx, legacy) = self.read_for_write()?;
        if !crate::arch::context_wants_xstate(&ctx) {
            return Ok((
                ctx,
                None,
                CapturedContextOut {
                    legacy,
                    xstate_hdr: None,
                    xstate_avx: None,
                },
            ));
        }
        // SAFETY: `ptr` is the caller's live `CONTEXT` pointer; `CONTEXT_EX` is
        // validated and fault-copied for user mode.
        let (xs, hdr_out, avx_out) = unsafe { capture_xstate_after_context(ptr, rq, false) }?;
        Ok((
            ctx,
            Some(xs),
            CapturedContextOut {
                legacy,
                xstate_hdr: Some(hdr_out),
                xstate_avx: avx_out,
            },
        ))
    }
}

impl<'s> UserIn<'s, crate::arch::seh::Context> {
    /// Capture a caller's `CONTEXT` and (when `CONTEXT_XSTATE` is requested)
    /// the following `CONTEXT_EX` + `XSAVE_AREA_HEADER` + AVX `YMMH` bytes for
    /// `NtSetContextThread`.
    pub(crate) fn capture_context_ex(
        self,
    ) -> Result<
        (
            crate::arch::seh::Context,
            Option<crate::arch::ContextXState>,
        ),
        NtError,
    > {
        let ptr = self.ptr.cast_mut();
        let rq = self.rq;
        let ctx = self.read()?;
        if !crate::arch::context_wants_xstate(&ctx) {
            return Ok((ctx, None));
        }
        // SAFETY: `ptr` is the caller's live `CONTEXT` pointer; `CONTEXT_EX` is
        // validated and fault-copied for user mode (read-only here).
        let (xs, hdr_out, avx_out) = unsafe { capture_xstate_after_context(ptr, rq, true) }?;
        hdr_out.ignore("NtSetContextThread only reads XSAVE_AREA_HEADER");
        let _ = avx_out;
        Ok((ctx, Some(xs)))
    }
}

impl<'s> UserInOut<'s, UNICODE_STRING> {
    /// Single-fetch the caller's `UNICODE_STRING` header, returning the header,
    /// a write-only [`UserOutBuf<'s>`] covering `(Buffer, MaximumLength)`, and
    /// a write-only [`UserOut<'s, UNICODE_STRING>`] to write back updated `Length`.
    #[inline]
    pub(crate) fn open_target_buf(
        self,
    ) -> Result<(UNICODE_STRING, UserOutBuf<'s>, UserOut<'s, UNICODE_STRING>), NtError> {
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

impl<'s> UserInOut<'s, nk_ntabi::alpc::PORT_MESSAGE> {
    /// Consuming single-fetch capture of a caller `PORT_MESSAGE` header plus its
    /// trailing payload bytes (`DataLength` clamped to both `CallerLayout::extent`
    /// and `max_data`), returning a write-only [`UserMsgOut<'s>`] so callers can
    /// echo `MessageId` or write a bounded reply without re-reading or exposing
    /// raw pointers.
    #[inline]
    pub(crate) fn capture_port_message_for_write(
        self,
        max_data: usize,
    ) -> Result<(nk_ntabi::alpc::PORT_MESSAGE, Vec<u8>, UserMsgOut<'s>), NtError> {
        let rq = self.rq;
        let ptr = self.ptr;
        let mode = rq.access_mode()?;
        let (hdr, out) = self.read_for_write()?;
        let avail_data = <nk_ntabi::alpc::PORT_MESSAGE as CallerLayout>::extent(&hdr)
            .saturating_sub(size_of::<nk_ntabi::alpc::PORT_MESSAGE>());
        let data_len = usize::from(hdr.DataLength).min(avail_data).min(max_data);
        let payload = if data_len > 0 {
            let p = ptr
                .cast::<u8>()
                .wrapping_add(size_of::<nk_ntabi::alpc::PORT_MESSAGE>());
            // SAFETY: caller supplied a `PORT_MESSAGE` whose `CallerLayout::extent`
            // covers `size_of::<PORT_MESSAGE>() + data_len` bytes.
            unsafe { capture_bytes(p, data_len, mode) }?
        } else {
            Vec::new()
        };
        Ok((
            hdr,
            payload,
            UserMsgOut {
                ptr: out.ptr,
                rq: out.rq,
            },
        ))
    }
}

impl<'s> UserInOut<'s, nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES> {
    /// Single-fetch the `ALPC_MESSAGE_ATTRIBUTES` header and open a length-bounded
    /// `UserInOutBuf<'s>` covering its allocated attributes.
    #[inline]
    pub(crate) fn open_attr_buf(
        self,
    ) -> Result<(nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES, UserInOutBuf<'s>), NtError> {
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
///
/// # Invariants
/// - `rq` carries the caller's entry `PreviousMode` and address space.
/// - For `KernelMode`, `ptr` is null or points to a valid self-delimiting
///   security structure; for `UserMode`, header and body reads are fault-copied.
#[must_use = "UserSelfDelimited handle must be captured or explicitly documented as ignored"]
pub(crate) struct UserSelfDelimited<'s> {
    ptr: *const u8,
    rq: &'s Requestor<'s>,
}

impl<'s> UserSelfDelimited<'s> {
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or point to a valid self-delimiting
    /// security structure (`SID`, `ACL`, or `SECURITY_DESCRIPTOR`).
    #[inline(always)]
    pub(in crate::syscall) unsafe fn new(ptr: *const u8, rq: &'s Requestor<'s>) -> Self {
        Self { ptr, rq }
    }

    /// Explicitly acknowledge that this optional security parameter is
    /// intentionally not captured by this service.
    #[inline(always)]
    pub(crate) const fn ignore(self, _reason: &'static str) {}

    #[inline(always)]
    pub(crate) fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    /// Consuming capture of a binary Windows SID with post-capture
    /// re-validation to eliminate TOCTOU double-fetch races.
    pub(crate) fn capture_sid(self) -> Result<crate::lib::security::Sid, NtError> {
        let _ = self.rq.access_mode()?;
        if self.ptr.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_SID));
        }
        let mut hdr = [0u8; 2];
        UserInBuf {
            ptr: self.ptr,
            len: Ok(hdr.len()),
            rq: self.rq,
        }
        .copy_to_slice(&mut hdr)?;
        if hdr[0] != 1 || hdr[1] > 15 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_SID));
        }
        let sub_bytes = usize::from(hdr[1]).saturating_mul(4);
        let len = 8usize.saturating_add(sub_bytes);
        let Ok(mut buf) = crate::rt::try_vec_with_capacity::<u8>(len) else {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        buf.resize(len, 0);
        UserInBuf {
            ptr: self.ptr,
            len: Ok(len),
            rq: self.rq,
        }
        .copy_to_slice(&mut buf)?;
        crate::lib::security::Sid::from_vec(buf).ok_or(nk_ntabi::nt_err!(STATUS_INVALID_SID))
    }

    /// Consuming capture of an `ACL` with post-capture re-validation to
    /// eliminate TOCTOU double-fetch races.
    pub(crate) fn capture_acl(self) -> Result<crate::lib::security::Acl, NtError> {
        let _ = self.rq.access_mode()?;
        if self.ptr.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_ACL));
        }
        let mut hdr = [0u8; 8];
        UserInBuf {
            ptr: self.ptr,
            len: Ok(hdr.len()),
            rq: self.rq,
        }
        .copy_to_slice(&mut hdr)?;
        let rev = hdr[0];
        let sz = usize::from(u16::from_le_bytes([hdr[2], hdr[3]]));
        if !(2..=4).contains(&rev) || sz < 8 || (sz & 3) != 0 || sz > 65536 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_ACL));
        }
        let Ok(mut buf) = crate::rt::try_vec_with_capacity::<u8>(sz) else {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        buf.resize(sz, 0);
        UserInBuf {
            ptr: self.ptr,
            len: Ok(sz),
            rq: self.rq,
        }
        .copy_to_slice(&mut buf)?;
        crate::lib::security::Acl::from_vec(buf).ok_or(nk_ntabi::nt_err!(STATUS_INVALID_ACL))
    }

    /// Consuming capture of a caller-supplied security descriptor, validating
    /// revision, SIDs, and ACLs.
    pub(crate) fn capture_sd(self) -> Result<crate::security::Copies, NtError> {
        let mode = self.rq.access_mode()?;
        // SAFETY: `UserSelfDelimited` invariant for kernel; probes/validates for user.
        unsafe { capture_sd_raw(self.ptr.cast(), mode) }
    }
}

/// Scoped, non-`Copy`, length-bounded read-only caller byte buffer.
///
/// Every read/capture method consumes `self`, preventing double-fetch TOCTOU.
#[must_use = "UserInBuf handle must be consumed or explicitly documented as ignored"]
pub(crate) struct UserInBuf<'s> {
    ptr: *const u8,
    len: Result<usize, NtError>,
    rq: &'s Requestor<'s>,
}

impl<'s> UserInBuf<'s> {
    /// # Safety
    /// For `KernelMode`, if `len` is `Ok(n)`, `ptr` must be null or readable
    /// for `n` bytes, and any nested pointers must satisfy `KernelMode` contracts.
    #[inline(always)]
    pub(in crate::syscall) unsafe fn new_result(
        ptr: *const u8,
        len: Result<usize, NtError>,
        rq: &'s Requestor<'s>,
    ) -> Self {
        Self { ptr, len, rq }
    }

    /// Explicitly acknowledge that this input buffer is intentionally unused.
    #[inline(always)]
    pub(crate) const fn ignore(self, _reason: &'static str) {}

    #[inline(always)]
    pub(crate) const fn null(rq: &'s Requestor<'s>) -> Self {
        Self {
            ptr: core::ptr::null(),
            len: Ok(0),
            rq,
        }
    }

    #[inline(always)]
    pub(crate) fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub(crate) fn addr(&self) -> usize {
        self.ptr.addr()
    }

    /// Verify that `[self, self + len)` lies strictly in user address space when
    /// called from `UserMode`.
    #[inline]
    pub(crate) fn check_user_range(&self, len: usize) -> Result<(), NtError> {
        if self.rq.is_user() && crate::memory::user::UserRange::new(self.ptr.addr(), len).is_none()
        {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        Ok(())
    }

    /// Probe `[self, self + len)` for reading with alignment `align`.
    #[inline]
    pub(crate) fn probe_read(&self, len: usize, align: usize) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if len == 0 {
            return Ok(());
        }
        if self.ptr.is_null() || len > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        probe_read(self.ptr.addr(), len, align, mode)
    }

    /// Consuming single-shot copy of the entire buffer (`self.len_checked()?` bytes).
    #[inline]
    pub(crate) fn capture_all(self) -> Result<Vec<u8>, NtError> {
        let avail = self.len?;
        self.capture_bytes(avail)
    }

    /// Consuming single-shot copy of `len` bytes into a freshly allocated `Vec<u8>`.
    #[inline]
    pub(crate) fn capture_bytes(self, len: usize) -> Result<Vec<u8>, NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if len == 0 {
            return Ok(Vec::new());
        }
        if self.ptr.is_null() || len > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        // SAFETY: bounds `[ptr, ptr + avail)` checked; probed/fault-copied for user.
        unsafe { capture_bytes(self.ptr, len, mode) }
    }

    /// Consuming single-shot copy of `dst.len()` bytes into `dst`.
    #[inline]
    pub(crate) fn copy_to_slice(self, dst: &mut [u8]) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if dst.is_empty() {
            return Ok(());
        }
        if self.ptr.is_null() || dst.len() > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        // SAFETY: bounds checked; probed/fault-copied for user.
        unsafe { copy_from_caller_raw(dst.as_mut_ptr(), self.ptr, dst.len(), mode) }
    }

    /// Consuming single-fetch read of `T` at offset 0.
    #[inline]
    pub(crate) fn read<T: FromBytes>(self) -> Result<T, NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if self.ptr.is_null() || size_of::<T>() > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        // SAFETY: bounds checked; probed/fault-copied for user.
        unsafe { read(self.ptr.cast::<T>(), mode) }
    }

    /// Consuming single-fetch capture of `T` into [`Captured<'s, T>`].
    #[inline]
    pub(crate) fn capture<T: FromBytes>(self) -> Result<Captured<'s, T>, NtError> {
        let rq = self.rq;
        let val = self.read()?;
        Ok(Captured { val, rq })
    }

    /// Consuming single-shot capture of `count` elements of `T` into
    /// [`Captured<'s, T>`] entries (using fallible allocation).
    pub(crate) fn capture_array<T: FromBytes>(
        self,
        count: usize,
    ) -> Result<Vec<Captured<'s, T>>, NtError> {
        let rq = self.rq;
        if size_of::<T>() == 0 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        if count == 0 {
            return Ok(Vec::new());
        }
        let Some(byte_len) = count.checked_mul(size_of::<T>()) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        };
        let bytes = self.capture_bytes(byte_len)?;
        let mut out = crate::rt::try_vec_with_capacity(count)?;
        for chunk in bytes.chunks_exact(size_of::<T>()) {
            if let Some(val) = T::read_from(chunk) {
                out.push(Captured { val, rq });
            }
        }
        Ok(out)
    }

    /// Consuming capture of a `UNICODE_STRING` stored at offset 0.
    #[inline]
    pub(crate) fn capture_unicode_string(self) -> Result<Vec<u16>, NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if self.ptr.is_null() || avail < size_of::<UNICODE_STRING>() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        // SAFETY: `avail >= size_of::<UNICODE_STRING>()` verified above.
        unsafe { capture_unicode_string(self.ptr.cast(), mode) }
    }

    /// Fault-protected copy of `dst.len()` bytes from `byte_offset` into `dst`.
    #[inline]
    pub(crate) fn copy_to_slice_at(
        &self,
        byte_offset: usize,
        dst: &mut [u8],
    ) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        let len = dst.len();
        if len == 0 {
            return Ok(());
        }
        let Some(end) = byte_offset.checked_add(len) else {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        };
        if self.ptr.is_null() || end > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        // SAFETY: `[byte_offset, end)` is within `[0, avail)` and `ptr` is non-null;
        // `dst` is a live mutable kernel slice of `len` bytes.
        unsafe {
            copy_from_caller_raw(
                dst.as_mut_ptr(),
                self.ptr.wrapping_add(byte_offset),
                len,
                mode,
            )
        }
    }

    /// Consuming capture of `NtRaiseHardError`'s parameters, the first
    /// `count` of them, and of the `UNICODE_STRING`s whose addresses are
    /// among them, as `error` says. The characters of a user-mode caller's
    /// string are only checked to lie in user memory, whether they can be
    /// read or not: whoever is told of the error reads them.
    pub(crate) fn capture_hard_error(
        self,
        error: &mut crate::lib::executive::harderror::HardError,
    ) -> Result<HardErrorStrings, NtError> {
        let rq = self.rq;
        let mut strings = HardErrorStrings::default();
        let count = error.count as usize;
        self.probe_read(
            count.saturating_mul(size_of::<usize>()),
            align_of::<usize>(),
        )?;
        for (slot, value) in error
            .parameters
            .iter_mut()
            .zip(self.capture_array::<usize>(count)?)
        {
            *slot = value.into_inner();
        }
        for ((index, string), address) in strings.iter_mut().enumerate().zip(error.parameters) {
            if !error.is_string(index) {
                continue;
            }
            let at = UserInBuf {
                ptr: UserHalf::va_mut::<u8>(address).cast_const(),
                len: Ok(size_of::<UNICODE_STRING>()),
                rq,
            };
            at.probe_read(size_of::<UNICODE_STRING>(), align_of::<UNICODE_STRING>())?;
            let found = at.read::<UNICODE_STRING>()?;
            let characters = UserInBuf {
                ptr: found.Buffer.cast::<u8>().cast_const(),
                len: Ok(usize::from(found.Length)),
                rq,
            };
            if found.Length != 0 {
                characters.check_user_range(usize::from(found.Length))?;
            }
            // Characters that cannot be read make an empty text.
            let mut text = Vec::new();
            if let Ok(bytes) = characters.capture_all() {
                text = crate::rt::try_vec_with_capacity(bytes.len() / 2)?;
                text.extend(
                    bytes
                        .as_chunks()
                        .0
                        .iter()
                        .map(|unit| u16::from_le_bytes(*unit)),
                );
            }
            *string = Some(text);
        }
        Ok(strings)
    }

    /// Consuming single-shot copy of `len` bytes into a [`CapturedBuf<'s>`]
    /// bound to the original [`Requestor<'s>`] and caller base address.
    #[inline]
    pub(crate) fn capture_buf_bytes(self, len: usize) -> Result<CapturedBuf<'s>, NtError> {
        let rq = self.rq;
        let base_addr = self.ptr.addr();
        let bytes = self.capture_bytes(len)?;
        Ok(CapturedBuf {
            bytes,
            base_addr,
            rq,
        })
    }

    /// Consuming single-shot copy of the entire buffer into a [`CapturedBuf<'s>`]
    /// bound to the original [`Requestor<'s>`] and caller base address.
    #[inline]
    pub(crate) fn capture_buf(self) -> Result<CapturedBuf<'s>, NtError> {
        let avail = self.len?;
        self.capture_buf_bytes(avail)
    }

    /// Consuming capture of `MEM_EXTENDED_PARAMETER[count]`, returning the
    /// captured [`nk_ntabi::mm::MEM_ADDRESS_REQUIREMENTS`] if any entry
    /// specifies `MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS`.
    pub(crate) fn capture_mem_address_requirements(
        self,
        count: u32,
    ) -> Result<Option<nk_ntabi::mm::MEM_ADDRESS_REQUIREMENTS>, NtError> {
        const PARAM_SZ: usize = size_of::<nk_ntabi::mm::MEM_EXTENDED_PARAMETER>();
        const ADDR_REQ: u64 = 1; // MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS
        if count == 0 {
            return Ok(None);
        }
        if self.is_null() || count > 16 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_6));
        }
        let rq = self.rq;
        let Some(byte_len) = (count as usize).checked_mul(PARAM_SZ) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_6));
        };
        let raw = self.capture_bytes(byte_len)?;
        let mut req_out = None;
        for chunk in raw.as_chunks::<PARAM_SZ>().0 {
            let Some(param) = nk_ntabi::mm::MEM_EXTENDED_PARAMETER::read_from(chunk) else {
                continue;
            };
            if (param.Type & 0xFF) == ADDR_REQ {
                let va = UserVa::from_u64(param.Value);
                let req = UserIn::<nk_ntabi::mm::MEM_ADDRESS_REQUIREMENTS> {
                    ptr: UserHalf::va_mut::<nk_ntabi::mm::MEM_ADDRESS_REQUIREMENTS>(va.addr())
                        .cast_const(),
                    rq,
                }
                .read()?;
                req_out = Some(req);
            }
        }
        Ok(req_out)
    }

    /// Consuming capture of `TIMER_SET_COALESCABLE_TIMER_INFO` for `NtSetTimerEx`,
    /// returning `(due_time, has_apc_routine, period, previous_state_out)`.
    pub(crate) fn capture_timer_set_coalescable(
        self,
    ) -> Result<(i64, bool, u32, UserOut<'s, u8>), NtError> {
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct TimerSetCoalescableInfo {
            due_time: i64,
            apc_routine: *mut c_void,
            apc_context: *mut c_void,
            wake_context: *mut c_void,
            period: u32,
            tolerable_delay: u32,
            previous_state: *mut u8,
        }
        const INFO_SIZE: usize = size_of::<TimerSetCoalescableInfo>();
        let rq = self.rq;
        if self.len? < INFO_SIZE {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let raw = self.capture_bytes(INFO_SIZE)?;
        let Some(due_b) = raw.get(0..8) else {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        };
        let Some(apc_b) = raw.get(8..16) else {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        };
        let Some(period_b) = raw.get(32..36) else {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        };
        let Some(prev_b) = raw.get(40..48) else {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        };
        let due_time = i64::from_le_bytes(
            due_b
                .try_into()
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?,
        );
        let has_apc = u64::from_le_bytes(
            apc_b
                .try_into()
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?,
        ) != 0;
        let period = u32::from_le_bytes(
            period_b
                .try_into()
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?,
        );
        let prev_addr = usize::from_le_bytes(
            prev_b
                .try_into()
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?,
        );
        let prev_out = UserOut {
            ptr: UserHalf::va_mut::<u8>(prev_addr),
            rq,
        };
        Ok((due_time, has_apc, period, prev_out))
    }

    /// Convert into an [`IoBuffer`] for IRP-backed I/O operations.
    #[inline(always)]
    pub(crate) fn into_io_buffer(self) -> Result<IoBuffer, NtError> {
        let len = self.len?;
        Ok(IoBuffer {
            ptr: self.ptr.cast_mut(),
            len,
        })
    }
}

/// Caller or kernel buffer descriptor carried into IRP-backed I/O paths
/// (`METHOD_BUFFERED`, `METHOD_IN_DIRECT` / `METHOD_OUT_DIRECT`, `METHOD_NEITHER`).
///
/// Centralizes user-range probing and fault-safe copy-in inside `capture.rs` so
/// `io::file` never dereferences or copies caller memory directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IoBuffer {
    ptr: *mut u8,
    len: usize,
}

impl IoBuffer {
    /// Empty buffer (null pointer, zero length).
    pub(crate) const NONE: Self = Self {
        ptr: core::ptr::null_mut(),
        len: 0,
    };

    /// Construct from a read-only kernel slice. An empty slice is [`Self::NONE`].
    #[inline(always)]
    pub(crate) fn of(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            Self::NONE
        } else {
            Self {
                ptr: bytes.as_ptr().cast_mut(),
                len: bytes.len(),
            }
        }
    }

    /// Construct from a writable kernel slice, preserving mutable provenance.
    #[inline(always)]
    pub(crate) fn of_mut(bytes: &mut [u8]) -> Self {
        if bytes.is_empty() {
            Self::NONE
        } else {
            Self {
                ptr: bytes.as_mut_ptr(),
                len: bytes.len(),
            }
        }
    }

    /// Numeric address of the buffer (`0` when absent).
    #[inline(always)]
    pub(crate) fn addr(self) -> usize {
        self.ptr.addr()
    }

    /// Raw pointer to the buffer for IRP `UserBuffer` / MDL setup.
    #[inline(always)]
    pub(crate) const fn ptr(self) -> *mut u8 {
        self.ptr
    }

    /// Byte length of the buffer.
    #[inline(always)]
    pub(crate) const fn len(self) -> usize {
        self.len
    }

    /// Normalize a null pointer to [`Self::NONE`], matching Windows I/O manager rules.
    #[inline(always)]
    pub(crate) fn if_present(self) -> Self {
        if self.ptr.is_null() { Self::NONE } else { self }
    }

    /// Probe a user-mode buffer for reading (`ProbeForRead`).
    #[inline]
    pub(crate) fn probe_read(self) -> Result<(), NtError> {
        user::UserRange::new(self.addr(), self.len)
            .map(|_| ())
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
    }

    /// Probe a user-mode buffer for writing (`ProbeForWrite`).
    #[inline]
    pub(crate) fn probe_write(self) -> Result<(), NtError> {
        let range = user::UserRange::new(self.addr(), self.len)
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        user::probe_range(range).map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
    }

    /// Fault-protected single-shot capture of the buffer into owned kernel memory.
    #[inline]
    pub(crate) fn capture_bytes(self, rq: &Requestor<'_>) -> Result<Vec<u8>, NtError> {
        UserInBuf {
            ptr: self.ptr.cast_const(),
            len: Ok(self.len),
            rq,
        }
        .capture_all()
    }

    /// Fault-protected write of `src` into the caller's I/O buffer.
    #[inline]
    pub(crate) fn write_bytes(self, rq: &Requestor<'_>, src: &[u8]) -> Result<(), NtError> {
        UserOutBuf {
            ptr: self.ptr,
            len: Ok(self.len),
            rq,
        }
        .copy_from_slice(src)
    }

    /// Copy the buffer into kernel `system` memory under `mode`, routing any
    /// user-range address through fault-safe user copy even for `KernelMode`.
    ///
    /// # Safety
    /// `system` must be writable for `self.len` bytes; for `KernelMode`
    /// kernel-range pointers, `self.ptr` must be readable for `self.len` bytes.
    #[inline]
    pub(crate) unsafe fn copy_in(self, system: *mut u8, mode: PreviousMode) -> Result<(), NtError> {
        // SAFETY: `system` is valid for `self.len` bytes per caller contract;
        // `copy_from_caller_raw` routes user-range addresses through fault-safe copy.
        unsafe { copy_from_caller_raw(system, self.ptr.cast_const(), self.len, mode) }
    }
}

/// The text of each of a hard error's parameters that is a string.
pub(crate) type HardErrorStrings =
    [Option<Vec<u16>>; nk_ntabi::harderror::MAXIMUM_HARDERROR_PARAMETERS];

/// `TEB.HardErrorMode` of the calling thread (`RtlSetThreadErrorMode`), or 0
/// for a thread that has no TEB or whose TEB cannot be read.
pub(crate) fn current_thread_error_mode() -> u32 {
    let thread = crate::kcore::thread::CurrentThread::current();
    let teb = crate::process::process::thread_teb(&thread).addr();
    if teb == 0 {
        return 0;
    }
    let mode = core::mem::offset_of!(nk_ntabi::user::TEB, HardErrorMode);
    UserHalf::new()
        .user_in::<u32>(teb.wrapping_add(mode))
        .read()
        .unwrap_or(0)
}

/// Single-fetched caller byte buffer bound to its originating [`Requestor<'s>`]
/// and caller base address, enabling safe nested-pointer decoding for
/// variable-layout Windows syscall buffers without exposing raw `User*::new`
/// constructors outside `kernel/syscall/`.
pub(crate) struct CapturedBuf<'s> {
    bytes: Vec<u8>,
    base_addr: usize,
    rq: &'s Requestor<'s>,
}

impl<'s> CapturedBuf<'s> {
    #[inline(always)]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[inline(always)]
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Read an `ALPC_SECURITY_ATTR.QoS` pointer projected from this captured
    /// `ALPC_MESSAGE_ATTRIBUTES` snapshot.
    pub(crate) fn read_alpc_security_qos(
        &self,
        attr: &nk_ntabi::alpc::ALPC_SECURITY_ATTR,
    ) -> Result<Option<SECURITY_QUALITY_OF_SERVICE>, NtError> {
        if attr.QoS.is_null() {
            return Ok(None);
        }
        UserIn::<SECURITY_QUALITY_OF_SERVICE> {
            ptr: UserHalf::va_mut::<SECURITY_QUALITY_OF_SERVICE>(attr.QoS.addr()).cast_const(),
            rq: self.rq,
        }
        .read()
        .map(Some)
    }

    /// Capture the indirect `ALPC_HANDLE_ATTR32` array referenced by an
    /// `ALPC_HANDLE_ATTR` with `ALPC_HANDLEFLG_DUPLICATE_INDIRECT`.
    pub(crate) fn capture_alpc_indirect_handles(
        &self,
        attr: &nk_ntabi::alpc::ALPC_HANDLE_ATTR,
        max_count: usize,
    ) -> Result<Vec<nk_ntabi::alpc::ALPC_HANDLE_ATTR32>, NtError> {
        const STRIDE: usize = size_of::<nk_ntabi::alpc::ALPC_HANDLE_ATTR32>();
        let count = (attr.ObjectType as usize).min(max_count);
        if count == 0 || attr.Handle.is_null() {
            return Ok(Vec::new());
        }
        let Some(byte_len) = count.checked_mul(STRIDE) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        };
        let arr_bytes = UserInBuf {
            ptr: attr.Handle.as_raw().cast(),
            len: Ok(byte_len),
            rq: self.rq,
        }
        .capture_all()?;
        let mut out = crate::rt::try_vec_with_capacity(count)?;
        for chunk in arr_bytes.as_chunks::<STRIDE>().0 {
            if let Some(entry) = nk_ntabi::alpc::ALPC_HANDLE_ATTR32::read_from(chunk) {
                out.push(entry);
            }
        }
        Ok(out)
    }

    /// Capture an ETW `WMI_LOGGER_INFORMATION` string field (`LoggerName` or
    /// `LogFileName`), handling inline offsets, base-relative pointers, and
    /// external caller buffers cleanly.
    pub(crate) fn capture_logger_unicode(
        &self,
        us: nk_ntabi::io::UNICODE_STRING64,
        max_bytes: usize,
    ) -> Result<Vec<u16>, NtError> {
        let byte_len = usize::from(us.Length) & !1;
        if byte_len == 0 || us.Buffer == 0 {
            return Ok(Vec::new());
        }
        if byte_len > max_bytes {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let buf_ptr =
            usize::try_from(us.Buffer).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        let owned;
        let raw: &[u8] = if let Some(slice) = buf_ptr
            .checked_add(byte_len)
            .and_then(|end| self.bytes.get(buf_ptr..end))
        {
            slice
        } else if self.base_addr != 0
            && let Some(rel) = buf_ptr.checked_sub(self.base_addr)
            && let Some(slice) = rel
                .checked_add(byte_len)
                .and_then(|end| self.bytes.get(rel..end))
        {
            slice
        } else {
            owned = UserInBuf {
                ptr: UserHalf::va_mut::<u8>(buf_ptr).cast_const(),
                len: Ok(byte_len),
                rq: self.rq,
            }
            .capture_bytes(byte_len)?;
            &owned
        };
        let mut out = crate::rt::try_vec_with_capacity::<u16>(raw.len() / 2)?;
        for &ch in raw.as_chunks::<2>().0 {
            let u = u16::from_le_bytes(ch);
            if u == 0 {
                break;
            }
            out.push(u);
        }
        Ok(out)
    }

    /// Gather user payload chunks referenced by an `ETW_TRACE_EVENT_INPUT`
    /// descriptor array (`UserData` / `UserDataCount`).
    pub(crate) fn capture_etw_event_payload(
        &self,
        ev_in: &nk_ntabi::etw::ETW_TRACE_EVENT_INPUT,
        max_count: usize,
        max_payload: usize,
    ) -> Result<Vec<u8>, NtError> {
        const DESC_STRIDE: usize = size_of::<nk_ntabi::etw::EVENT_DATA_DESCRIPTOR>();
        const EVENT_DATA_DESCRIPTOR_TYPE_NONE: u32 = 0;
        let ud_count = ev_in.UserDataCount as usize;
        let ud_ptr = usize::try_from(ev_in.UserData).unwrap_or(0);
        let mut payload = Vec::new();
        if ud_count == 0 || ud_count > max_count || ud_ptr == 0 {
            return Ok(payload);
        }
        let Some(desc_bytes) = ud_count.checked_mul(DESC_STRIDE) else {
            return Ok(payload);
        };
        let Ok(descs) = (UserInBuf {
            ptr: UserHalf::va_mut::<u8>(ud_ptr).cast_const(),
            len: Ok(desc_bytes),
            rq: self.rq,
        })
        .capture_bytes(desc_bytes) else {
            return Ok(payload);
        };
        for chunk in descs.as_chunks::<DESC_STRIDE>().0 {
            let Some(desc) = nk_ntabi::etw::EVENT_DATA_DESCRIPTOR::read_from(chunk) else {
                continue;
            };
            let d_ptr = usize::try_from(desc.Ptr).unwrap_or(0);
            let d_sz = desc.Size as usize;
            let d_type = desc.Reserved & 0xFF;
            if d_type == EVENT_DATA_DESCRIPTOR_TYPE_NONE
                && d_ptr != 0
                && d_sz > 0
                && payload.len().saturating_add(d_sz) <= max_payload
                && let Ok(chunk_bytes) = (UserInBuf {
                    ptr: UserHalf::va_mut::<u8>(d_ptr).cast_const(),
                    len: Ok(d_sz),
                    rq: self.rq,
                })
                .capture_bytes(d_sz)
            {
                if payload.try_reserve(chunk_bytes.len()).is_err() {
                    return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                }
                payload.extend_from_slice(&chunk_bytes);
            }
        }
        Ok(payload)
    }

    /// Decode an active `WORKER_FACTORY_DEFERRED_WORK` ALPC send request
    /// (`Flags & 1 != 0`) into `(port_handle, flags, send_message)`.
    pub(crate) fn capture_worker_deferred_alpc(
        &self,
    ) -> Option<(
        nk_ntabi::ob::Handle,
        u32,
        UserInOut<'s, nk_ntabi::alpc::PORT_MESSAGE>,
    )> {
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct WorkerFactoryDeferredWork {
            alpc_send_message: *const nk_ntabi::alpc::PORT_MESSAGE,
            alpc_send_message_port: *mut c_void,
            alpc_send_message_flags: u32,
            flags: u32,
        }
        crate::impl_from_bytes_struct!(WorkerFactoryDeferredWork {
            alpc_send_message: *const nk_ntabi::alpc::PORT_MESSAGE,
            alpc_send_message_port: *mut c_void,
            alpc_send_message_flags: u32,
            flags: u32,
        });
        let dw = WorkerFactoryDeferredWork::read_from_prefix(&self.bytes)?;
        if (dw.flags & 1) == 0
            || dw.alpc_send_message.is_null()
            || dw.alpc_send_message_port.is_null()
        {
            return None;
        }
        Some((
            nk_ntabi::ob::Handle::from_raw(dw.alpc_send_message_port),
            dw.alpc_send_message_flags,
            UserInOut {
                ptr: dw.alpc_send_message.cast_mut(),
                rq: self.rq,
            },
        ))
    }

    /// Decode `SystemProcessIdInformation` (`length == 24`) into
    /// `(pid, image_name_max_len, image_name_out_buf)`.
    pub(crate) fn open_process_id_image_name(&self) -> Option<(usize, u16, UserOutBuf<'s>)> {
        if self.bytes.len() != 24 {
            return None;
        }
        let pid_bytes: [u8; 8] = self.bytes.get(0..8)?.try_into().ok()?;
        let max_bytes: [u8; 2] = self.bytes.get(10..12)?.try_into().ok()?;
        let dst_bytes: [u8; 8] = self.bytes.get(16..24)?.try_into().ok()?;
        let pid = usize::from_le_bytes(pid_bytes);
        let max_len = u16::from_le_bytes(max_bytes);
        let dst_addr = usize::from_le_bytes(dst_bytes);
        let out = UserOutBuf {
            ptr: UserHalf::va_mut::<u8>(dst_addr),
            len: Ok(usize::from(max_len)),
            rq: self.rq,
        };
        Some((pid, max_len, out))
    }
}

/// Capture a caller-mode `OBJECT_ATTRIBUTES` referenced inside an IRP
/// `SystemBuffer` (e.g., `WMIOPENGUIDBLOCK.ObjectAttributes` in
/// `\Device\WMIDataDevice` IOCTLs), validating user pointers when
/// `mode == PreviousMode::User`.
///
/// # Safety
/// For `PreviousMode::Kernel`, `oa_addr` must be `0` or point to a valid
/// readable kernel `OBJECT_ATTRIBUTES` (and any referenced `ObjectName` /
/// `SecurityDescriptor` / `SecurityQualityOfService`). For `PreviousMode::User`,
/// every pointer is range-checked and fault-copied.
pub(crate) unsafe fn capture_irp_object_attributes(
    oa_addr: usize,
    mode: PreviousMode,
) -> Result<Option<CapturedObjectAttributes>, NtError> {
    if oa_addr == 0 {
        return Ok(None);
    }
    let ptr = UserHalf::va_mut::<nk_ntabi::ob::OBJECT_ATTRIBUTES>(oa_addr).cast_const();
    // SAFETY: per caller contract for `KernelMode`; probed and fault-copied for `UserMode`.
    unsafe { capture_object_attributes(ptr, mode) }
}

/// Scoped, non-`Copy`, length-bounded write-only caller byte buffer.
#[must_use = "UserOutBuf handle must be written or explicitly documented as ignored"]
pub(crate) struct UserOutBuf<'s> {
    ptr: *mut u8,
    len: Result<usize, NtError>,
    rq: &'s Requestor<'s>,
}

impl<'s> UserOutBuf<'s> {
    /// # Safety
    /// For `KernelMode`, if `len` is `Ok(n)`, `ptr` must be null or writable for `n` bytes.
    #[inline(always)]
    pub(in crate::syscall) unsafe fn new_result(
        ptr: *mut u8,
        len: Result<usize, NtError>,
        rq: &'s Requestor<'s>,
    ) -> Self {
        Self { ptr, len, rq }
    }

    /// Explicitly acknowledge that this output buffer is intentionally unused.
    #[inline(always)]
    pub(crate) const fn ignore(self, _reason: &'static str) {}

    #[inline(always)]
    pub(crate) fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub(crate) fn addr(&self) -> usize {
        self.ptr.addr()
    }

    #[inline(always)]
    pub(crate) fn len_checked(&self) -> Result<usize, NtError> {
        self.len
    }

    /// Verify that `[self, self + len)` lies strictly in user address space when
    /// called from `UserMode`.
    #[inline]
    pub(crate) fn check_user_range(&self, len: usize) -> Result<(), NtError> {
        if self.rq.is_user() && crate::memory::user::UserRange::new(self.ptr.addr(), len).is_none()
        {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        Ok(())
    }

    /// Probe `[self, self + len)` for reading with alignment `align`.
    #[inline]
    pub(crate) fn probe_read(&self, len: usize, align: usize) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if len == 0 {
            return Ok(());
        }
        if self.ptr.is_null() || len > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        probe_read(self.ptr.addr(), len, align, mode)
    }

    /// Probe `[self, self + len)` for writing with alignment `align`, touching
    /// each user page on `UserMode` as `ProbeForWrite` does.
    #[inline]
    pub(crate) fn probe_write(&self, len: usize, align: usize) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if len == 0 {
            return Ok(());
        }
        if self.ptr.is_null() || len > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        probe_write(self.ptr.addr(), len, align, mode)
    }

    /// Fault-protected write of `T` at offset 0 (bounds-checked against `self.len`).
    #[inline]
    pub(crate) fn write<T: IntoBytes>(&mut self, value: T) -> Result<(), NtError> {
        self.write_at(0, value)
    }

    /// Fault-protected write of `T` at `byte_offset` bytes (bounds-checked).
    #[inline]
    pub(crate) fn write_at<T: IntoBytes>(
        &mut self,
        byte_offset: usize,
        value: T,
    ) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if self.ptr.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        let Some(end) = byte_offset.checked_add(size_of::<T>()) else {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        };
        if end > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        let p = self.ptr.wrapping_add(byte_offset).cast::<T>();
        // SAFETY: `[byte_offset, end)` is within `[0, avail)` and `ptr` is non-null.
        unsafe { write(p, value, mode) }
    }

    /// Fault-protected copy of `src` at offset 0 (bounds-checked).
    #[inline]
    pub(crate) fn copy_from_slice(&mut self, src: &[u8]) -> Result<(), NtError> {
        self.write_slice_at(0, src)
    }

    /// Fault-protected copy of `src` at `byte_offset` bytes (bounds-checked).
    #[inline]
    pub(crate) fn write_slice_at(&mut self, byte_offset: usize, src: &[u8]) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        let len = src.len();
        if len == 0 {
            return Ok(());
        }
        let Some(end) = byte_offset.checked_add(len) else {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        };
        if self.ptr.is_null() || end > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        // SAFETY: `[byte_offset, end)` is within `[0, avail)` and `ptr` is non-null;
        // `src` is a live kernel slice of `len` bytes.
        unsafe { copy_to_caller_raw(self.ptr.wrapping_add(byte_offset), src.as_ptr(), len, mode) }
    }

    /// Fault-protected write of a padding-free header struct `T` at offset 0
    /// followed immediately by `tail` bytes at `size_of::<T>()`, verifying the
    /// combined length fits before writing anything.
    #[inline]
    pub(crate) fn write_struct_then_tail<T: IntoBytes>(
        &mut self,
        head: T,
        tail: &[u8],
    ) -> Result<(), NtError> {
        let avail = self.len?;
        let Some(total) = size_of::<T>().checked_add(tail.len()) else {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        };
        if self.ptr.is_null() || total > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        self.write(head)?;
        self.write_slice_at(size_of::<T>(), tail)
    }

    /// Write a `UNICODE_STRING` at offset 0 with inter-field padding deterministically zeroed.
    #[inline]
    pub(crate) fn write_unicode_string(&mut self, value: UNICODE_STRING) -> Result<(), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if self.ptr.is_null() || avail < size_of::<UNICODE_STRING>() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        let buf = encode_unicode_string(value);
        // SAFETY: `avail >= size_of::<UNICODE_STRING>()` verified above.
        unsafe { copy_to_caller(self.ptr, &buf, mode) }
    }

    /// Write a `UNICODE_STRING` at offset 0 with inter-field padding deterministically zeroed
    /// and a [`UserVa`] buffer address (no raw pointer needed at the call site).
    #[inline]
    pub(crate) fn write_unicode_string_va(
        &mut self,
        len: u16,
        max_len: u16,
        buffer: UserVa,
    ) -> Result<(), NtError> {
        self.write_unicode_string(UNICODE_STRING {
            Length: len,
            MaximumLength: max_len,
            Buffer: UserHalf::va_mut(buffer.addr()),
        })
    }

    /// Convert into an [`IoBuffer`] for IRP-backed I/O operations.
    #[inline(always)]
    pub(crate) fn into_io_buffer(self) -> Result<IoBuffer, NtError> {
        let len = self.len?;
        Ok(IoBuffer { ptr: self.ptr, len })
    }
}

/// Output of [`UserInOutBuf::capture_key_value_entries`]: the captured
/// `KEY_VALUE_ENTRY` headers, their decoded UTF-16 `ValueName` strings, and
/// the write-only output handle for updating entry lengths/offsets.
pub(crate) type CapturedKeyValueEntries<'s> = (
    Vec<nk_ntabi::cm::KEY_VALUE_ENTRY>,
    Vec<Vec<u16>>,
    UserOutBuf<'s>,
);

/// Scoped, non-`Copy`, length-bounded read-write caller byte buffer.
///
/// Every read/capture method consumes `self` and returns a write-only
/// [`UserOutBuf<'s>`], preventing double-fetch TOCTOU on in/out buffers.
#[must_use = "UserInOutBuf handle must be consumed or explicitly documented as ignored"]
pub(crate) struct UserInOutBuf<'s> {
    ptr: *mut u8,
    len: Result<usize, NtError>,
    rq: &'s Requestor<'s>,
}

impl<'s> UserInOutBuf<'s> {
    /// # Safety
    /// For `KernelMode`, if `len` is `Ok(n)`, `ptr` must be null or readable
    /// and writable for `n` bytes.
    #[inline(always)]
    pub(in crate::syscall) unsafe fn new_result(
        ptr: *mut u8,
        len: Result<usize, NtError>,
        rq: &'s Requestor<'s>,
    ) -> Self {
        Self { ptr, len, rq }
    }

    #[inline(always)]
    pub(crate) fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    #[inline(always)]
    pub(crate) fn addr(&self) -> usize {
        self.ptr.addr()
    }

    /// Verify that `[self, self + len)` lies strictly in user address space when
    /// called from `UserMode`.
    #[inline]
    pub(crate) fn check_user_range(&self, len: usize) -> Result<(), NtError> {
        if self.rq.is_user() && crate::memory::user::UserRange::new(self.ptr.addr(), len).is_none()
        {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        Ok(())
    }

    /// Probe `[self, self + len)` for reading with alignment `align`.
    #[inline]
    pub(crate) fn probe_read(&self, len: usize, align: usize) -> Result<(), NtError> {
        let avail = self.len?;
        if len == 0 {
            return Ok(());
        }
        if self.ptr.is_null() || len > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        probe_read(self.ptr.addr(), len, align, self.rq.access_mode()?)
    }

    #[inline(always)]
    pub(crate) fn len_checked(&self) -> Result<usize, NtError> {
        self.len
    }

    /// Consuming single-shot copy of `len` bytes into a [`CapturedBuf<'s>`]
    /// bound to the original [`Requestor<'s>`] and caller base address,
    /// returning `(captured, write_only_out)`.
    #[inline]
    pub(crate) fn capture_buf_for_write(
        self,
        len: usize,
    ) -> Result<(CapturedBuf<'s>, UserOutBuf<'s>), NtError> {
        let rq = self.rq;
        let base_addr = self.ptr.addr();
        let (bytes, out) = self.capture_for_write(len)?;
        Ok((
            CapturedBuf {
                bytes,
                base_addr,
                rq,
            },
            out,
        ))
    }

    /// Downgrade into a write-only [`UserOutBuf<'s>`] without reading.
    #[inline(always)]
    pub(crate) fn into_out(self) -> UserOutBuf<'s> {
        UserOutBuf {
            ptr: self.ptr,
            len: self.len,
            rq: self.rq,
        }
    }

    /// Consuming single-shot copy of `len` input bytes, returning `(bytes, write_only_out)`.
    #[inline]
    pub(crate) fn capture_for_write(
        self,
        len: usize,
    ) -> Result<(Vec<u8>, UserOutBuf<'s>), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        let bytes = if len == 0 {
            Vec::new()
        } else {
            if self.ptr.is_null() || len > avail {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
            }
            // SAFETY: bounds checked; probed/fault-copied for user.
            unsafe { capture_bytes(self.ptr.cast_const(), len, mode) }?
        };
        Ok((bytes, self.into_out()))
    }

    /// Consuming single-shot capture of `count` `KEY_VALUE_ENTRY` structures
    /// along with each entry's referenced `ValueName` `UNICODE_STRING`,
    /// returning `(entries, names, write_only_out)` for `NtQueryMultipleValueKey`.
    pub(crate) fn capture_key_value_entries(
        self,
        count: usize,
    ) -> Result<CapturedKeyValueEntries<'s>, NtError> {
        const STRIDE: usize = size_of::<nk_ntabi::cm::KEY_VALUE_ENTRY>();
        let rq = self.rq;
        let Some(byte_len) = count.checked_mul(STRIDE) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        };
        let mut entries = crate::rt::try_vec_with_capacity(count)?;
        let mut names = crate::rt::try_vec_with_capacity(count)?;
        let (raw_entries, entries_out) = self.capture_for_write(byte_len)?;
        for chunk in raw_entries.as_chunks::<STRIDE>().0 {
            let Some(e) = <nk_ntabi::cm::KEY_VALUE_ENTRY as FromBytes>::read_from(chunk) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            };
            let n = UserIn::<UNICODE_STRING> {
                ptr: e.ValueName.as_ptr(),
                rq,
            }
            .capture_unicode_string()?;
            entries.push(e);
            names.push(n);
        }
        Ok((entries, names, entries_out))
    }

    /// Consuming single-shot copy into `dst`, returning a write-only [`UserOutBuf<'s>`].
    #[inline]
    pub(crate) fn copy_to_slice_for_write(self, dst: &mut [u8]) -> Result<UserOutBuf<'s>, NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if !dst.is_empty() {
            if self.ptr.is_null() || dst.len() > avail {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
            }
            // SAFETY: bounds checked; probed/fault-copied for user.
            unsafe {
                copy_from_caller_raw(dst.as_mut_ptr(), self.ptr.cast_const(), dst.len(), mode)
            }?;
        }
        Ok(self.into_out())
    }

    /// Consuming single-fetch read of `T` at offset 0, returning `(val, write_only_out)`.
    #[inline]
    pub(crate) fn read_for_write<T: FromBytes>(self) -> Result<(T, UserOutBuf<'s>), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if self.ptr.is_null() || size_of::<T>() > avail {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        // SAFETY: bounds checked; probed/fault-copied for user.
        let val = unsafe { read(self.ptr.cast::<T>(), mode) }?;
        Ok((val, self.into_out()))
    }

    /// Consuming single-fetch read of `T` at offset 0 when no write-back is needed.
    #[inline]
    pub(crate) fn read<T: FromBytes>(self) -> Result<T, NtError> {
        self.read_for_write().map(|(v, _)| v)
    }

    /// Consuming capture of a `UNICODE_STRING` stored at offset 0.
    #[inline]
    pub(crate) fn capture_unicode_string(self) -> Result<Vec<u16>, NtError> {
        self.capture_unicode_string_for_write()
            .map(|(units, _)| units)
    }

    /// Capture a `UNICODE_STRING` at offset 0 and convert the remaining handle
    /// into a write-only [`UserOutBuf<'s>`] for in/out structs whose first
    /// field is a `UNICODE_STRING` (e.g., `SYSTEM_GDI_DRIVER_INFORMATION`).
    #[inline]
    pub(crate) fn capture_unicode_string_for_write(
        self,
    ) -> Result<(Vec<u16>, UserOutBuf<'s>), NtError> {
        let mode = self.rq.access_mode()?;
        let avail = self.len?;
        if self.ptr.is_null() || avail < size_of::<UNICODE_STRING>() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        // SAFETY: `avail >= size_of::<UNICODE_STRING>()` verified above.
        let units = unsafe { capture_unicode_string(self.ptr.cast(), mode) }?;
        Ok((units, self.into_out()))
    }
}

/// Specification for a header-counted caller buffer whose length is derived
/// from a single read of `Self::Header` at the syscall boundary.
pub(crate) trait CountedSpec {
    type Header: FromBytes + Copy;
    /// Byte offset from the structure start to the variable trailing payload.
    const TAIL_OFFSET: usize;
    /// Compute the trailing byte count after `TAIL_OFFSET` from the captured header.
    fn tail_len(hdr: &Self::Header) -> Result<usize, NtError>;
}

/// `TOKEN_GROUPS`: `GroupCount: u32`, 4-byte pad, `[SID_AND_ATTRIBUTES; GroupCount]`.
pub(crate) struct TokenGroupsSpec;
impl CountedSpec for TokenGroupsSpec {
    type Header = u32;
    const TAIL_OFFSET: usize = 8;
    #[inline]
    fn tail_len(count: &u32) -> Result<usize, NtError> {
        (*count as usize)
            .checked_mul(16)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))
    }
}

/// `TOKEN_PRIVILEGES`: `PrivilegeCount: u32`, `[LUID_AND_ATTRIBUTES; PrivilegeCount]`.
pub(crate) struct TokenPrivilegesSpec;
impl CountedSpec for TokenPrivilegesSpec {
    type Header = u32;
    const TAIL_OFFSET: usize = 4;
    #[inline]
    fn tail_len(count: &u32) -> Result<usize, NtError> {
        (*count as usize)
            .checked_mul(12)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))
    }
}

/// `PRIVILEGE_SET` leading header (`PrivilegeCount: u32`, `Control: u32`).
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct PrivilegeSetHeader {
    pub privilege_count: u32,
    pub control: u32,
}

crate::impl_pod_struct!(PrivilegeSetHeader {
    privilege_count: u32,
    control: u32,
});

/// `PRIVILEGE_SET`: `(PrivilegeCount, Control)`, `[LUID_AND_ATTRIBUTES; PrivilegeCount]`.
pub(crate) struct PrivilegeSetSpec;
impl CountedSpec for PrivilegeSetSpec {
    type Header = PrivilegeSetHeader;
    const TAIL_OFFSET: usize = 8;
    #[inline]
    fn tail_len(hdr: &PrivilegeSetHeader) -> Result<usize, NtError> {
        (hdr.privilege_count as usize)
            .checked_mul(12)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))
    }
}

/// A boundary descriptor (`crate::lib::object::boundary`): four 32-bit words,
/// the third of them the size of the whole descriptor, then its items.
pub(crate) struct BoundarySpec;
impl CountedSpec for BoundarySpec {
    type Header = [u32; 4];
    const TAIL_OFFSET: usize = crate::lib::object::boundary::HEADER;
    #[inline]
    fn tail_len(header: &[u32; 4]) -> Result<usize, NtError> {
        (header[2] as usize)
            .checked_sub(Self::TAIL_OFFSET)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))
    }
}

/// `PS_ATTRIBUTE_LIST`: `TotalLength: usize`, trailing `PS_ATTRIBUTE` entries.
pub(crate) struct PsAttrListSpec;
impl CountedSpec for PsAttrListSpec {
    type Header = usize;
    const TAIL_OFFSET: usize = size_of::<usize>();
    #[inline]
    fn tail_len(total: &usize) -> Result<usize, NtError> {
        total
            .checked_sub(Self::TAIL_OFFSET)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))
    }
}

/// `RTL_USER_PROCESS_PARAMETERS`: `MaximumLength: u32`, trailing parameter block.
pub(crate) struct ProcessParamsSpec;
impl CountedSpec for ProcessParamsSpec {
    type Header = u32;
    const TAIL_OFFSET: usize = size_of::<u32>();
    #[inline]
    fn tail_len(max_len: &u32) -> Result<usize, NtError> {
        const MIN_LEN: usize = size_of::<nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS>();
        let raw = *max_len as usize;
        if raw < MIN_LEN {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        raw.checked_sub(Self::TAIL_OFFSET)
            .ok_or(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))
    }
}

/// Single-fetch header-counted caller input buffer.
///
/// The syscall thunk reads `S::Header` ONCE and stores the result inside
/// `UserCounted`. The service consumes `self` to copy only the trailing payload
/// bytes, so the leading count/length can never be double-fetched or race
/// between bounds calculation and payload parsing.
///
/// # Invariants
/// - `header` was read at most once from `ptr` under `rq` at construction.
/// - For `KernelMode`, `ptr` is null or covers `S::TAIL_OFFSET + tail_len`
///   readable bytes when `header` is `Ok(Some((_, tail_len)))`.
#[must_use = "UserCounted handle must be consumed or explicitly documented as ignored"]
pub(crate) struct UserCounted<'s, S: CountedSpec> {
    ptr: *const u8,
    header: Result<Option<(S::Header, usize)>, NtError>,
    rq: &'s Requestor<'s>,
}

impl<'s, S: CountedSpec> UserCounted<'s, S> {
    /// Capture `S::Header` once at the syscall thunk and compute `tail_len`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or point to a valid `S` structure.
    #[inline]
    pub(in crate::syscall) unsafe fn from_raw(ptr: *const u8, rq: &'s Requestor<'s>) -> Self {
        let header = if ptr.is_null() {
            Ok(None)
        } else {
            rq.access_mode().and_then(|mode| {
                // SAFETY: per the contract; fault-protected for `UserMode`.
                unsafe { read::<S::Header>(ptr.cast(), mode) }.and_then(|h| {
                    let tail = S::tail_len(&h)?;
                    Ok(Some((h, tail)))
                })
            })
        };
        Self { ptr, header, rq }
    }

    #[inline(always)]
    pub(crate) fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    /// Consume `self` and copy the trailing payload bytes `[TAIL_OFFSET..TAIL_OFFSET+tail_len]`
    /// once, enforcing `tail_len <= max_tail` (returning `too_big` if exceeded).
    #[inline]
    #[allow(clippy::type_complexity)]
    pub(crate) fn capture_tail_capped(
        self,
        max_tail: usize,
        too_big: NtError,
    ) -> Result<Option<(S::Header, Vec<u8>)>, NtError> {
        let Some((hdr, tail_len)) = self.header? else {
            return Ok(None);
        };
        if tail_len > max_tail {
            return Err(too_big);
        }
        let tail = if tail_len == 0 {
            Vec::new()
        } else {
            let mode = self.rq.access_mode()?;
            let tail_ptr = self.ptr.wrapping_add(S::TAIL_OFFSET);
            // SAFETY: `hdr` and `tail_len` were validated above; probed/fault-copied for user.
            unsafe { capture_bytes(tail_ptr, tail_len, mode) }?
        };
        Ok(Some((hdr, tail)))
    }
}

/// Single-fetch header-counted caller in/out buffer (e.g. `NtPrivilegeCheck`'s
/// `PRIVILEGE_SET`).
///
/// # Invariants
/// - `header` was read at most once from `ptr` under `rq` at construction.
/// - For `KernelMode`, `ptr` is null or covers `S::TAIL_OFFSET + tail_len`
///   readable/writable bytes when `header` is `Ok(Some((_, tail_len)))`.
#[must_use = "UserCountedInOut handle must be consumed or explicitly documented as ignored"]
pub(crate) struct UserCountedInOut<'s, S: CountedSpec> {
    ptr: *mut u8,
    header: Result<Option<(S::Header, usize)>, NtError>,
    rq: &'s Requestor<'s>,
}

impl<'s, S: CountedSpec> UserCountedInOut<'s, S> {
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or point to a valid mutable `S` structure.
    #[inline]
    pub(in crate::syscall) unsafe fn from_raw(ptr: *mut u8, rq: &'s Requestor<'s>) -> Self {
        let header = if ptr.is_null() {
            Ok(None)
        } else {
            rq.access_mode().and_then(|mode| {
                // SAFETY: per the contract; fault-protected for `UserMode`.
                unsafe { read::<S::Header>(ptr.cast(), mode) }.and_then(|h| {
                    let tail = S::tail_len(&h)?;
                    Ok(Some((h, tail)))
                })
            })
        };
        Self { ptr, header, rq }
    }

    /// Consume `self`, copy the trailing payload bytes once, and return a
    /// write-only [`UserOutBuf<'s>`] covering the trailing payload for write-back.
    #[inline]
    #[allow(clippy::type_complexity)]
    pub(crate) fn capture_tail_for_write(
        self,
        max_tail: usize,
        too_big: NtError,
    ) -> Result<Option<(S::Header, Vec<u8>, UserOutBuf<'s>)>, NtError> {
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
            let mode = self.rq.access_mode()?;
            // SAFETY: `hdr` and `tail_len` validated above; probed/fault-copied for user.
            unsafe { capture_bytes(tail_ptr.cast_const(), tail_len, mode) }?
        };
        let out = UserOutBuf {
            ptr: tail_ptr,
            len: Ok(tail_len),
            rq: self.rq,
        };
        Ok(Some((hdr, tail, out)))
    }
}

impl<'s> UserCounted<'s, TokenGroupsSpec> {
    /// Single-fetch capture of `TOKEN_GROUPS`: reuses the thunk's captured
    /// `GroupCount`, copies `[8..8 + count * 16]` once, and returns each
    /// `SID_AND_ATTRIBUTES` wrapped in [`Captured`] for typed `nested!` SID capture.
    pub(crate) fn capture_entries(
        self,
        max_count: usize,
    ) -> Result<Option<Vec<Captured<'s, nk_ntabi::se::SID_AND_ATTRIBUTES>>>, NtError> {
        let rq = self.rq;
        let Some((count, tail)) = self.capture_tail_capped(
            max_count.saturating_mul(size_of::<nk_ntabi::se::SID_AND_ATTRIBUTES>()),
            nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER),
        )?
        else {
            return Ok(None);
        };
        let Ok(mut out) = crate::rt::try_vec_with_capacity(count as usize) else {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        for chunk in tail
            .as_chunks::<{ size_of::<nk_ntabi::se::SID_AND_ATTRIBUTES>() }>()
            .0
        {
            if let Some(val) = nk_ntabi::se::SID_AND_ATTRIBUTES::read_from(chunk) {
                out.push(Captured { val, rq });
            }
        }
        Ok(Some(out))
    }
}

impl<'s> UserCounted<'s, TokenPrivilegesSpec> {
    /// Single-fetch capture of `TOKEN_PRIVILEGES`: reuses the thunk's captured
    /// `PrivilegeCount` and copies `[4..4 + count * 12]` once.
    pub(crate) fn capture_entries(
        self,
        max_count: usize,
    ) -> Result<Option<Vec<nk_ntabi::se::LUID_AND_ATTRIBUTES>>, NtError> {
        let Some((count, tail)) = self.capture_tail_capped(
            max_count.saturating_mul(size_of::<nk_ntabi::se::LUID_AND_ATTRIBUTES>()),
            nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER),
        )?
        else {
            return Ok(None);
        };
        let Ok(mut out) = crate::rt::try_vec_with_capacity(count as usize) else {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        for chunk in tail
            .as_chunks::<{ size_of::<nk_ntabi::se::LUID_AND_ATTRIBUTES>() }>()
            .0
        {
            if let Some(val) = nk_ntabi::se::LUID_AND_ATTRIBUTES::read_from(chunk) {
                out.push(val);
            }
        }
        Ok(Some(out))
    }
}

impl<'s> UserCountedInOut<'s, PrivilegeSetSpec> {
    /// Single-fetch capture of `PRIVILEGE_SET`: reuses the thunk's captured
    /// `(PrivilegeCount, Control)`, copies the trailing `LUID_AND_ATTRIBUTES`
    /// array once, and returns a write-only [`UserOutBuf`] covering the array.
    #[allow(clippy::type_complexity)]
    pub(crate) fn capture_entries_for_write(
        self,
        max_count: usize,
    ) -> Result<
        Option<(
            PrivilegeSetHeader,
            Vec<nk_ntabi::se::LUID_AND_ATTRIBUTES>,
            UserOutBuf<'s>,
        )>,
        NtError,
    > {
        let Some((hdr, tail, out_buf)) = self.capture_tail_for_write(
            max_count.saturating_mul(size_of::<nk_ntabi::se::LUID_AND_ATTRIBUTES>()),
            nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER),
        )?
        else {
            return Ok(None);
        };
        let Ok(mut entries) = crate::rt::try_vec_with_capacity(hdr.privilege_count as usize) else {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        for chunk in tail
            .as_chunks::<{ size_of::<nk_ntabi::se::LUID_AND_ATTRIBUTES>() }>()
            .0
        {
            if let Some(val) = nk_ntabi::se::LUID_AND_ATTRIBUTES::read_from(chunk) {
                entries.push(val);
            }
        }
        Ok(Some((hdr, entries, out_buf)))
    }
}

/// Decoded `PS_ATTRIBUTE` entry captured safely from `UserCounted<'s, PsAttrListSpec>`.
pub(crate) enum CapturedPsAttr<'s> {
    ImageName(alloc::string::String),
    ParentProcess(u64),
    Token(u64),
    HandleList(Vec<u64>),
    JobList(Vec<u64>),
    ClientId {
        dst: UserOut<'s, nk_ntabi::user::CLIENT_ID>,
        size: usize,
        return_length: UserOut<'s, usize>,
    },
    TebAddress {
        dst: UserOut<'s, UserVa>,
        size: usize,
        return_length: UserOut<'s, usize>,
    },
    ImageInfo {
        dst: UserOut<'s, nk_ntabi::mm::SECTION_IMAGE_INFORMATION>,
        size: usize,
        return_length: UserOut<'s, usize>,
    },
}

impl<'s> UserCounted<'s, PsAttrListSpec> {
    /// Single-fetch capture and typed decoding of a `PS_ATTRIBUTE_LIST`
    /// (`NtCreateUserProcess` / `NtCreateThreadEx`).
    pub(crate) fn capture_ps_attributes(
        self,
        max_total: usize,
    ) -> Result<Option<Vec<CapturedPsAttr<'s>>>, NtError> {
        const PS_ATTR_PARENT_PROCESS: usize = 0;
        const PS_ATTR_TOKEN: usize = 2;
        const PS_ATTR_CLIENT_ID: usize = 3;
        const PS_ATTR_TEB_ADDRESS: usize = 4;
        const PS_ATTR_IMAGE_NAME: usize = 5;
        const PS_ATTR_IMAGE_INFO: usize = 6;
        const PS_ATTR_HANDLE_LIST: usize = 11;
        const PS_ATTR_JOB_LIST: usize = 19;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct RawPsAttribute {
            attribute: usize,
            size: usize,
            value: usize,
            return_length: *mut usize,
        }
        crate::impl_from_bytes_struct!(RawPsAttribute {
            attribute: usize,
            size: usize,
            value: usize,
            return_length: *mut usize,
        });

        let rq = self.rq;
        let Some((_total, tail)) = self.capture_tail_capped(
            max_total.saturating_sub(PsAttrListSpec::TAIL_OFFSET),
            nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER),
        )?
        else {
            return Ok(None);
        };
        const ELEM: usize = size_of::<RawPsAttribute>();
        let count = tail.len() / ELEM;
        let mut out = crate::rt::try_vec_with_capacity(count)?;
        for chunk in tail.as_chunks::<ELEM>().0 {
            let Some(attr) = RawPsAttribute::read_from(chunk) else {
                continue;
            };
            let ret = UserOut {
                ptr: attr.return_length,
                rq,
            };
            match attr.attribute & 0xFFFF {
                PS_ATTR_IMAGE_NAME => {
                    if attr.size > 0 && attr.size <= 65536 {
                        let bytes = UserInBuf {
                            ptr: UserHalf::va_mut::<u8>(attr.value).cast_const(),
                            len: Ok(attr.size),
                            rq,
                        }
                        .capture_bytes(attr.size)?;
                        let units: Vec<u16> = bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_le_bytes(*c))
                            .take_while(|&c| c != 0)
                            .collect();
                        out.push(CapturedPsAttr::ImageName(crate::rt::try_utf16_lossy(
                            &units,
                        )?));
                    }
                }
                PS_ATTR_PARENT_PROCESS => {
                    if attr.value != 0 {
                        out.push(CapturedPsAttr::ParentProcess(attr.value as u64));
                    }
                }
                PS_ATTR_TOKEN => {
                    if attr.value != 0 {
                        out.push(CapturedPsAttr::Token(attr.value as u64));
                    }
                }
                PS_ATTR_HANDLE_LIST => {
                    let n_handles = attr.size.checked_div(size_of::<usize>()).unwrap_or(0);
                    let mut handles = Vec::new();
                    if n_handles > 0 && n_handles <= 256 && attr.value != 0 {
                        let byte_len = n_handles.saturating_mul(size_of::<usize>());
                        let raw = UserInBuf {
                            ptr: UserHalf::va_mut::<u8>(attr.value).cast_const(),
                            len: Ok(byte_len),
                            rq,
                        }
                        .capture_bytes(byte_len)?;
                        for c in raw.as_chunks::<{ size_of::<usize>() }>().0 {
                            let h = usize::from_le_bytes(*c);
                            if h != 0 {
                                crate::rt::try_push(&mut handles, h as u64)?;
                            }
                        }
                    }
                    out.push(CapturedPsAttr::HandleList(handles));
                }
                PS_ATTR_JOB_LIST => {
                    let n_jobs = attr.size.checked_div(size_of::<usize>()).unwrap_or(0);
                    if n_jobs > 0 && n_jobs <= 64 && attr.value != 0 {
                        let byte_len = n_jobs.saturating_mul(size_of::<usize>());
                        let raw = UserInBuf {
                            ptr: UserHalf::va_mut::<u8>(attr.value).cast_const(),
                            len: Ok(byte_len),
                            rq,
                        }
                        .capture_bytes(byte_len)?;
                        let mut jobs = Vec::new();
                        for c in raw.as_chunks::<{ size_of::<usize>() }>().0 {
                            let h = usize::from_le_bytes(*c);
                            if h != 0 {
                                crate::rt::try_push(&mut jobs, h as u64)?;
                            }
                        }
                        out.push(CapturedPsAttr::JobList(jobs));
                    }
                }
                PS_ATTR_CLIENT_ID => {
                    out.push(CapturedPsAttr::ClientId {
                        dst: UserOut {
                            ptr: UserHalf::va_mut::<nk_ntabi::user::CLIENT_ID>(attr.value),
                            rq,
                        },
                        size: attr.size,
                        return_length: ret,
                    });
                }
                PS_ATTR_TEB_ADDRESS => {
                    out.push(CapturedPsAttr::TebAddress {
                        dst: UserOut {
                            ptr: UserHalf::va_mut::<UserVa>(attr.value),
                            rq,
                        },
                        size: attr.size,
                        return_length: ret,
                    });
                }
                PS_ATTR_IMAGE_INFO => {
                    out.push(CapturedPsAttr::ImageInfo {
                        dst: UserOut {
                            ptr: UserHalf::va_mut::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>(
                                attr.value,
                            ),
                            rq,
                        },
                        size: attr.size,
                        return_length: ret,
                    });
                }
                _ => {}
            }
        }
        Ok(Some(out))
    }
}

/// Captured `RTL_USER_PROCESS_PARAMETERS` strings and environment from caller.
pub(crate) struct CapturedProcessParams {
    pub image_path: Vec<u16>,
    pub command_line: Vec<u16>,
    pub current_dir: Vec<u16>,
    pub dll_path: Vec<u16>,
    pub window_title: Vec<u16>,
    pub desktop_info: Vec<u16>,
    pub shell_info: Vec<u16>,
    pub runtime_data: Vec<u16>,
    pub environment: Vec<u16>,
    pub std_input: *mut c_void,
    pub std_output: *mut c_void,
    pub std_error: *mut c_void,
    pub console_handle: *mut c_void,
    pub console_flags: u32,
    pub window_flags: u32,
    pub show_window_flags: u32,
}

fn map_params_err(e: crate::lib::process::params::ParamsError) -> NtError {
    match e {
        crate::lib::process::params::ParamsError::InvalidParameter => {
            nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)
        }
        crate::lib::process::params::ParamsError::OutOfBounds => {
            nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION)
        }
        crate::lib::process::params::ParamsError::NoMemory => {
            nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)
        }
    }
}

fn read_param_string(
    raw_block: &[u8],
    rq: &Requestor<'_>,
    normalized: bool,
    us: UNICODE_STRING,
) -> Result<Vec<u16>, NtError> {
    if us.Length == 0 || us.Buffer.is_null() {
        return Ok(Vec::new());
    }
    if normalized {
        let (_units, byte_len) =
            crate::lib::process::params::validated_string_len(us.Length).map_err(map_params_err)?;
        let raw = UserInBuf {
            ptr: us.Buffer.cast(),
            len: Ok(byte_len),
            rq,
        }
        .capture_all()?;
        crate::lib::process::params::decode_utf16_nul(&raw).map_err(map_params_err)
    } else {
        crate::lib::process::params::extract_inline_string(raw_block, us.Buffer.addr(), us.Length)
            .map_err(map_params_err)
    }
}

fn decode_process_params_bytes(
    raw_block: &[u8],
    rq: &Requestor<'_>,
) -> Result<
    (
        nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS,
        CapturedProcessParams,
    ),
    NtError,
> {
    let pp = nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS::read_from_prefix(raw_block)
        .ok_or(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))?;
    let normalized = (pp.Flags & nk_ntabi::user::RTL_USER_PROC_PARAMS_NORMALIZED) != 0;

    let image_path = read_param_string(raw_block, rq, normalized, pp.ImagePathName)?;
    let command_line = read_param_string(raw_block, rq, normalized, pp.CommandLine)?;
    let current_dir = read_param_string(raw_block, rq, normalized, pp.CurrentDirectory.DosPath)?;
    let dll_path = read_param_string(raw_block, rq, normalized, pp.DllPath)?;
    let window_title = read_param_string(raw_block, rq, normalized, pp.WindowTitle)?;
    let desktop_info = read_param_string(raw_block, rq, normalized, pp.DesktopInfo)?;
    let shell_info = read_param_string(raw_block, rq, normalized, pp.ShellInfo)?;
    let runtime_data = read_param_string(raw_block, rq, normalized, pp.RuntimeData)?;

    let environment = if pp.Environment.is_null() {
        Vec::new()
    } else {
        let env_raw = pp.Environment.addr();
        let env_abs = normalized || env_raw > 0x10000;
        if !env_abs {
            crate::lib::process::params::extract_inline_environment(
                raw_block,
                env_raw,
                pp.EnvironmentSize,
            )
            .map_err(map_params_err)?
        } else if pp.EnvironmentSize > 0
            && pp.EnvironmentSize <= crate::lib::process::params::MAX_EXPLICIT_ENV_BYTES
        {
            let bytes_len = pp.EnvironmentSize & !1;
            let raw = UserInBuf {
                ptr: UserHalf::va_mut::<u8>(env_raw).cast_const(),
                len: Ok(bytes_len),
                rq,
            }
            .capture_all()?;
            crate::lib::process::params::decode_environment_bytes(&raw).map_err(map_params_err)?
        } else {
            const MAX_ENV_UNITS: usize =
                crate::lib::process::params::MAX_SCAN_ENV_BYTES / size_of::<u16>();
            let max_units = MAX_ENV_UNITS;
            let mut env = Vec::new();
            let mut prev_nul = false;
            for i in 0..max_units {
                let off = i
                    .checked_mul(size_of::<u16>())
                    .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
                let addr = env_raw
                    .checked_add(off)
                    .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
                let ch = UserIn::<u16> {
                    ptr: UserHalf::va_mut::<u16>(addr).cast_const(),
                    rq,
                }
                .read()?;
                crate::rt::try_push(&mut env, ch)?;
                if ch == 0 {
                    if prev_nul || i == 0 {
                        break;
                    }
                    prev_nul = true;
                } else {
                    prev_nul = false;
                }
            }
            crate::lib::process::params::ensure_double_nul(&mut env).map_err(map_params_err)?;
            env
        }
    };

    Ok((
        pp,
        CapturedProcessParams {
            image_path,
            command_line,
            current_dir,
            dll_path,
            window_title,
            desktop_info,
            shell_info,
            runtime_data,
            environment,
            std_input: pp.StandardInput,
            std_output: pp.StandardOutput,
            std_error: pp.StandardError,
            console_handle: pp.ConsoleHandle,
            console_flags: pp.ConsoleFlags,
            window_flags: pp.WindowFlags,
            show_window_flags: pp.ShowWindowFlags,
        },
    ))
}

impl UserCounted<'_, BoundarySpec> {
    /// The whole descriptor, read once: the header the thunk read and the
    /// items after it. `None` if the caller gave none. A descriptor
    /// larger than Windows takes is refused unread.
    pub(crate) fn capture_descriptor(self) -> Result<Option<Vec<u8>>, NtError> {
        let Some((header, items)) = self.capture_tail_capped(
            crate::lib::object::boundary::MOST_ITEMS,
            nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER),
        )?
        else {
            return Ok(None);
        };
        let Ok(mut all) = crate::rt::try_vec_with_capacity::<u8>(
            BoundarySpec::TAIL_OFFSET.saturating_add(items.len()),
        ) else {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        for word in header {
            all.extend_from_slice(&word.to_le_bytes());
        }
        all.extend_from_slice(&items);
        Ok(Some(all))
    }
}

impl<'s> UserCounted<'s, ProcessParamsSpec> {
    /// Single-fetch capture of `RTL_USER_PROCESS_PARAMETERS`: reuses the
    /// thunk's captured `MaximumLength: u32`, copies `[4..max_len]` once, and
    /// returns the complete contiguous byte image `[0..max_len]` (with bytes
    /// `0..4` stamped from the captured `MaximumLength`).
    pub(crate) fn capture_full(self, max_bytes: usize) -> Result<Option<Vec<u8>>, NtError> {
        let Some((max_len, tail)) = self.capture_tail_capped(
            max_bytes.saturating_sub(ProcessParamsSpec::TAIL_OFFSET),
            nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER),
        )?
        else {
            return Ok(None);
        };
        let Ok(mut full) = crate::rt::try_vec_with_capacity::<u8>(max_len as usize) else {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        full.extend_from_slice(&max_len.to_le_bytes());
        full.extend_from_slice(&tail);
        Ok(Some(full))
    }

    /// Single-fetch capture and full string/environment decoding of caller
    /// `RTL_USER_PROCESS_PARAMETERS`.
    pub(crate) fn capture_process_params(
        self,
        max_bytes: usize,
    ) -> Result<
        Option<(
            nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS,
            CapturedProcessParams,
        )>,
        NtError,
    > {
        let rq = self.rq;
        let Some(raw) = self.capture_full(max_bytes)? else {
            return Ok(None);
        };
        decode_process_params_bytes(&raw, rq).map(Some)
    }
}

pub(in crate::syscall) use ddi::{
    capture_bytes, capture_object_attributes, capture_sd as capture_sd_raw, capture_unicode_string,
    copy_to_caller, read, write,
};

/// Narrow, allowlist-ratcheted capture bridge for irreducible non-SSDT DDI and
/// `METHOD_NEITHER` IRP boundaries (`ObCreateObject`, `ObOpenObjectByName`,
/// `IoCreateFileEx`, `MmProbeAndLockSelectedPages`, `PsCaptureUserProcessParameters`,
/// `pnp::devapi`/`devquery`, and `security::Copies::try_of_selected`).
///
/// Captures/writes directly into owned Rust values without allowing external
/// code to mint `User*` handles.
pub(crate) mod ddi {
    use super::*;

    pub(crate) use super::encode_iosb;

    /// Read a `Copy` value from `ptr` using fault-protected copy for `UserMode`.
    ///
    /// Rejects null pointers with `STATUS_ACCESS_VIOLATION` in every mode.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for reading `size_of::<T>()` bytes.
    pub(crate) unsafe fn read<T: FromBytes>(
        ptr: *const T,
        mode: PreviousMode,
    ) -> Result<T, NtError> {
        if ptr.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        if !mode.is_user() && (ptr.addr() as u64) >= USER_PROBE_ADDRESS {
            // SAFETY: kernel-mode caller contract; non-null kernel address checked above.
            return Ok(unsafe { ptr.read_unaligned() });
        }
        if mode.is_user() {
            probe_read(ptr.addr(), size_of::<T>(), 1, mode)?;
        }
        let user_ptr = user::UserPtr::<T>::new(ptr.addr())
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        user::read_pod_user(user_ptr).map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
    }

    /// Write an `IntoBytes` value to `ptr` using fault-protected copy for `UserMode`.
    ///
    /// Rejects null pointers with `STATUS_ACCESS_VIOLATION` in every mode.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for writing `size_of::<T>()` bytes.
    pub(crate) unsafe fn write<T: IntoBytes>(
        ptr: *mut T,
        value: T,
        mode: PreviousMode,
    ) -> Result<(), NtError> {
        if ptr.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        if !mode.is_user() && (ptr.addr() as u64) >= USER_PROBE_ADDRESS {
            // SAFETY: kernel-mode caller contract; non-null kernel address checked above.
            unsafe { ptr.write_unaligned(value) };
            return Ok(());
        }
        if mode.is_user() {
            probe_read(ptr.addr(), size_of::<T>(), 1, mode)?;
        }
        let user_ptr = user::UserPtr::<T>::new(ptr.addr())
            .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        user::write_pod_user(user_ptr, &value)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
    }

    /// Capture a caller `UNICODE_STRING` into kernel memory.
    ///
    /// A null `ptr` returns an empty `Vec<u16>`. For `UserMode`, validates
    /// alignment and bounds of both the `UNICODE_STRING` header and its UTF-16
    /// buffer.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` is null or points to a valid `UNICODE_STRING`.
    pub(crate) unsafe fn capture_unicode_string(
        ptr: *const UNICODE_STRING,
        mode: PreviousMode,
    ) -> Result<Vec<u16>, NtError> {
        if ptr.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: `read` reads kernel pointers directly and fault-copies user pointers
        // (including probed user pointers forwarded by kernel drivers under `KernelMode`).
        let header = unsafe { read(ptr, mode) }?;
        let units = if mode.is_user() {
            probe::check_unicode_string(
                header.Length,
                header.MaximumLength,
                header.Buffer.addr() as u64,
                USER_PROBE_ADDRESS,
            )
            .map_err(map_probe)?
        } else {
            usize::from(header.Length / 2)
        };
        if units == 0 {
            return Ok(Vec::new());
        }
        if header.Buffer.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        let byte_len = units
            .checked_mul(2)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        let mut out = Vec::new();
        if out.try_reserve_exact(units).is_err() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        out.resize(units, 0);
        // SAFETY: `out` holds `byte_len` writable bytes; `copy_from_caller_raw`
        // routes any `< USER_PROBE_ADDRESS` buffer through `nk_fault_copy`.
        unsafe {
            copy_from_caller_raw(
                out.as_mut_ptr().cast::<u8>(),
                header.Buffer.cast::<u8>(),
                byte_len,
                mode,
            )
        }?;
        Ok(out)
    }

    /// Copy `src` from kernel memory into caller memory `dst`.
    ///
    /// Rejects null `dst` when `src` is non-empty in every mode.
    ///
    /// # Safety
    /// For `KernelMode`, `dst` must be null or writable for `src.len()` bytes.
    pub(crate) unsafe fn copy_to_caller(
        dst: *mut u8,
        src: &[u8],
        mode: PreviousMode,
    ) -> Result<(), NtError> {
        // SAFETY: `src` is a live kernel slice; `dst` satisfies caller contract.
        unsafe { copy_to_caller_raw(dst, src.as_ptr(), src.len(), mode) }
    }

    /// Capture an optional `OBJECT_ATTRIBUTES` into kernel memory under `mode`.
    ///
    /// Validates `Length == size_of::<OBJECT_ATTRIBUTES>()`, `OBJ_VALID_ATTRIBUTES`,
    /// and eagerly captures any non-null `ObjectName`, `SecurityDescriptor`, and
    /// `SecurityQualityOfService` into kernel-owned memory. For `UserMode`, strips
    /// `OBJ_KERNEL_HANDLE` as Windows' `ObpCaptureObjectAttributes` does.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` is null or points to a valid `OBJECT_ATTRIBUTES`.
    pub(crate) unsafe fn capture_object_attributes(
        ptr: *const OBJECT_ATTRIBUTES,
        mode: PreviousMode,
    ) -> Result<Option<CapturedObjectAttributes>, NtError> {
        if ptr.is_null() {
            return Ok(None);
        }
        // SAFETY: kernel-mode contract or fault-protected user read.
        let raw = unsafe { read(ptr, mode) }?;
        if raw.Length as usize != size_of::<OBJECT_ATTRIBUTES>() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let mut attributes = raw.Attributes;
        if mode.is_user() {
            attributes &= !OBJ_KERNEL_HANDLE;
        }
        if attributes & !OBJ_VALID_ATTRIBUTES != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        if (attributes & (OBJ_INHERIT | OBJ_EXCLUSIVE)) == (OBJ_INHERIT | OBJ_EXCLUSIVE) {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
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
            // SAFETY: kernel contract or fault-protected user SD capture.
            // Errors are stored rather than returned eagerly so operations that
            // ignore creation SDs (e.g. `NtCreateKey` opening an existing key)
            // match Windows error precedence without retaining any raw pointer.
            Some(unsafe { capture_sd_raw(raw.SecurityDescriptor, mode) })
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
            mode,
        }))
    }

    /// Copy `len` bytes from caller pointer `ptr` into a freshly allocated `Vec<u8>`.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be readable for `len` bytes (when `len > 0`).
    pub(crate) unsafe fn capture_bytes(
        ptr: *const u8,
        len: usize,
        mode: PreviousMode,
    ) -> Result<Vec<u8>, NtError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > MAX_CAPTURE_BYTES {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        if mode.is_user() {
            probe_read(ptr.addr(), len, 1, mode)?;
        } else if ptr.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        let mut out = Vec::new();
        if out.try_reserve_exact(len).is_err() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        out.resize(len, 0);
        // SAFETY: `out` has `len` bytes; caller contract or probed above.
        unsafe { copy_from_caller_raw(out.as_mut_ptr(), ptr, out.len(), mode) }?;
        Ok(out)
    }

    /// Capture a caller-supplied security descriptor under `mode`, routing any
    /// user-range address through fault-safe user copy regardless of `PreviousMode`.
    ///
    /// # Safety
    /// For `KernelMode`, `descriptor` must point to a valid security descriptor
    /// (user-range addresses are still copied fault-safely without probing).
    pub(crate) unsafe fn capture_sd(
        descriptor: *const c_void,
        mode: PreviousMode,
    ) -> Result<crate::security::Copies, NtError> {
        if descriptor.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let rq = &Requestor {
            mode,
            entry_process: crate::process::process::active_address_space_id(),
            _scope: PhantomData,
            _not_send_sync: PhantomData,
        };
        let in_user_range = (descriptor.addr() as u64) < USER_PROBE_ADDRESS;
        if !mode.is_user() && !in_user_range {
            let rev = UserIn::<u8> {
                ptr: descriptor.cast(),
                rq,
            }
            .read()?;
            if rev != crate::lib::security::SECURITY_DESCRIPTOR_REVISION {
                return Err(nk_ntabi::nt_err!(STATUS_UNKNOWN_REVISION));
            }
            // SAFETY: kernel-mode contract guarantees `descriptor` is a valid kernel SD.
            unsafe {
                crate::security::Copies::try_of_selected(
                    descriptor.cast(),
                    crate::security::Copies::ALL_PARTS,
                )
            }
        } else {
            const SE_SELF_RELATIVE: u16 = 0x8000;
            const SD_REL_HDR: usize = 20;
            const SD_ABS_HDR: usize = 40;
            let mut rel_hdr = [0u8; SD_REL_HDR];
            UserInBuf {
                ptr: descriptor.cast::<u8>(),
                len: Ok(SD_REL_HDR),
                rq,
            }
            .copy_to_slice(&mut rel_hdr)?;
            if rel_hdr[0] != 1 {
                return Err(nk_ntabi::nt_err!(STATUS_UNKNOWN_REVISION));
            }
            let control = u16::from_le_bytes([rel_hdr[2], rel_hdr[3]]);
            let mut part_ptrs: [*const u8; 4] = if (control & SE_SELF_RELATIVE) != 0 {
                let base = descriptor.addr();
                let mut ptrs = [core::ptr::null(); 4];
                let Some(tail) = rel_hdr.get(4..SD_REL_HDR) else {
                    return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
                };
                for (slot, chunk) in ptrs.iter_mut().zip(tail.as_chunks::<4>().0) {
                    let off = u32::from_le_bytes(*chunk) as usize;
                    if off != 0 {
                        if base.checked_add(off).is_none() {
                            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
                        }
                        *slot = descriptor.cast::<u8>().wrapping_add(off);
                    }
                }
                ptrs
            } else {
                let mut abs_hdr = [0u8; SD_ABS_HDR];
                if let Some(dst) = abs_hdr.get_mut(..SD_REL_HDR) {
                    dst.copy_from_slice(&rel_hdr);
                }
                if let Some(dst_tail) = abs_hdr.get_mut(SD_REL_HDR..) {
                    UserInBuf {
                        ptr: descriptor.cast::<u8>().wrapping_add(SD_REL_HDR),
                        len: Ok(dst_tail.len()),
                        rq,
                    }
                    .copy_to_slice(dst_tail)?;
                }
                let mut ptrs = [core::ptr::null(); 4];
                let Some(tail) = abs_hdr.get(8..SD_ABS_HDR) else {
                    return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
                };
                for (slot, chunk) in ptrs.iter_mut().zip(tail.as_chunks::<8>().0) {
                    let raw = usize::from_le_bytes(*chunk);
                    *slot = UserHalf::va_mut::<u8>(raw).cast_const();
                }
                ptrs
            };
            if control & crate::lib::security::SE_SACL_PRESENT == 0 {
                part_ptrs[2] = core::ptr::null();
            }
            if control & crate::lib::security::SE_DACL_PRESENT == 0 {
                part_ptrs[3] = core::ptr::null();
            }
            let owner = (!part_ptrs[0].is_null())
                .then(|| {
                    UserSelfDelimited {
                        ptr: part_ptrs[0],
                        rq,
                    }
                    .capture_sid()
                })
                .transpose()?;
            let group = (!part_ptrs[1].is_null())
                .then(|| {
                    UserSelfDelimited {
                        ptr: part_ptrs[1],
                        rq,
                    }
                    .capture_sid()
                })
                .transpose()?;
            let sacl = (!part_ptrs[2].is_null())
                .then(|| {
                    UserSelfDelimited {
                        ptr: part_ptrs[2],
                        rq,
                    }
                    .capture_acl()
                })
                .transpose()?;
            let dacl = (!part_ptrs[3].is_null())
                .then(|| {
                    UserSelfDelimited {
                        ptr: part_ptrs[3],
                        rq,
                    }
                    .capture_acl()
                })
                .transpose()?;
            Ok(crate::security::Copies {
                control,
                owner,
                group,
                sacl,
                dacl,
            })
        }
    }

    /// Capture and decode `RTL_USER_PROCESS_PARAMETERS` from a raw pointer under
    /// `mode` (used by `PsCaptureUserProcessParameters`).
    ///
    /// # Safety
    /// For `KernelMode`, `in_params` must point to a valid readable
    /// `RTL_USER_PROCESS_PARAMETERS` structure and its referenced strings/env.
    pub(crate) unsafe fn capture_process_params(
        in_params: *const c_void,
        mode: PreviousMode,
        max_bytes: usize,
    ) -> Result<
        (
            nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS,
            CapturedProcessParams,
        ),
        NtError,
    > {
        if in_params.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let rq = Requestor {
            mode,
            entry_process: crate::process::process::active_address_space_id(),
            _scope: PhantomData,
            _not_send_sync: PhantomData,
        };
        let hdr = UserIn::<u32> {
            ptr: in_params.cast(),
            rq: &rq,
        }
        .read()?;
        let tail = ProcessParamsSpec::tail_len(&hdr)?;
        let counted = UserCounted::<ProcessParamsSpec> {
            ptr: in_params.cast(),
            header: Ok(Some((hdr, tail))),
            rq: &rq,
        };
        counted
            .capture_process_params(max_bytes)?
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))
    }

    /// Capture a `PORT_MESSAGE` header and its inline payload under `mode`
    /// (used by kernel-mode LPC exports `LpcRequestPort` / `LpcSendWaitReceivePort`).
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must point to a readable `PORT_MESSAGE` followed
    /// by `hdr.DataLength` readable payload bytes.
    pub(crate) unsafe fn capture_port_message(
        ptr: *const nk_ntabi::alpc::PORT_MESSAGE,
        max_data: usize,
        mode: PreviousMode,
    ) -> Result<(nk_ntabi::alpc::PORT_MESSAGE, Vec<u8>), NtError> {
        let rq = Requestor {
            mode,
            entry_process: crate::process::process::active_address_space_id(),
            _scope: PhantomData,
            _not_send_sync: PhantomData,
        };
        UserIn { ptr, rq: &rq }.capture_port_message(max_data)
    }
}

#[cfg(feature = "selftest")]
mod selftest_buf_ctors {
    use super::{FromBytes, IntoBytes, IoBuffer, Requestor, UserHalf, UserInOutBuf, UserOut};

    impl IoBuffer {
        /// Construct from a raw pointer and byte length for selftests exercising
        /// raw/negative user-mode buffer probes.
        ///
        /// # Safety
        /// For `KernelMode`, `ptr` must be null or valid for `len` bytes.
        #[inline(always)]
        pub(crate) unsafe fn from_raw(ptr: *mut u8, len: usize) -> Self {
            Self { ptr, len }
        }
    }

    impl<'s, T: IntoBytes> UserOut<'s, T> {
        /// Safely wrap a uniquely borrowed kernel output slot bound to `rq`.
        #[inline(always)]
        pub(crate) fn from_local(dst: &'s mut T, rq: &'s Requestor<'s>) -> Self {
            Self {
                ptr: core::ptr::from_mut(dst),
                rq,
            }
        }
    }

    impl<'s, T: FromBytes + IntoBytes> UserOut<'s, T> {
        /// Construct a [`UserOut<'s, T>`] pointing at an unmapped user VA for
        /// selftests verifying fault-path rollback (e.g. `PendingHandle::publish_to`).
        #[inline]
        pub(crate) fn selftest_unmapped(addr: usize, rq: &'s Requestor<'s>) -> Self {
            Self {
                ptr: UserHalf::va_mut(addr),
                rq,
            }
        }

        /// Construct a null `UserOut<'s, T>` bound to `rq`.
        #[inline(always)]
        pub(crate) const fn null(rq: &'s Requestor<'s>) -> Self {
            Self {
                ptr: core::ptr::null_mut(),
                rq,
            }
        }
    }

    impl<'s> UserInOutBuf<'s> {
        /// Safely wrap a uniquely borrowed kernel read/write byte slice bound to `rq`.
        #[inline(always)]
        pub(crate) fn from_mut_slice(buf: &'s mut [u8], rq: &'s Requestor<'s>) -> Self {
            Self {
                ptr: buf.as_mut_ptr(),
                len: Ok(buf.len()),
                rq,
            }
        }
    }
}

#[cfg(feature = "selftest")]
/// Exercise `capture` with a mapped user page, invalid/kernel pointers,
/// misalignment, `UNICODE_STRING`, and `OBJECT_ATTRIBUTES`.
pub(crate) fn self_test() -> Result<(), &'static str> {
    let va = user::USER_PROBE_ADDRESS
        .saturating_sub((crate::memory::PAGE_SIZE as u64).saturating_mul(2));
    user::map_pages(va, 1).map_err(|_| "capture test: cannot map user page")?;
    let result = (|| {
        let va_usize = usize::try_from(va).map_err(|_| "64-bit VA")?;
        let base = core::ptr::with_exposed_provenance_mut::<u8>(va_usize);
        // 1. Kernel pointer rejected for UserMode.
        let klocal = 0x1234_5678u32;
        // SAFETY: intentionally testing kernel-address rejection in UserMode.
        if unsafe { read(&raw const klocal, PreviousMode::User) }
            != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err("capture::read accepted a kernel pointer from UserMode");
        }
        // 2. Misaligned probe rejected with STATUS_DATATYPE_MISALIGNMENT.
        // SAFETY: testing alignment rejection in UserMode.
        let unaligned = unsafe { base.add(1).cast::<u32>() };
        if probe_read(
            unaligned.addr(),
            size_of::<u32>(),
            align_of::<u32>(),
            PreviousMode::User,
        ) != Err(nk_ntabi::nt_err!(STATUS_DATATYPE_MISALIGNMENT))
        {
            return Err("capture::probe_read did not return STATUS_DATATYPE_MISALIGNMENT");
        }
        // 3. Unmapped user page rejected with STATUS_ACCESS_VIOLATION.
        let unmapped = core::ptr::with_exposed_provenance::<u32>(
            va_usize.saturating_add(crate::memory::PAGE_SIZE),
        );
        // SAFETY: probed in UserMode.
        if unsafe { read(unmapped, PreviousMode::User) }
            != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err("capture::read on unmapped page did not return STATUS_ACCESS_VIOLATION");
        }
        // 4. Write + read round trip on mapped user page (via `UserHalf` too).
        let word = base.cast::<u64>();
        let uh = UserHalf::new();
        if uh.user_in::<u32>((&raw const klocal).addr()).read()
            != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err("UserHalf::user_in accepted a kernel address");
        }
        uh.user_out::<u64>(word.addr())
            .write(0xDEAD_BEEF_CAFE_BABEu64)
            .map_err(|_| "UserHalf::user_out failed on mapped user page")?;
        let got = uh
            .user_in::<u64>(word.addr())
            .read()
            .map_err(|_| "UserHalf::user_in failed on mapped user page")?;
        if got != 0xDEAD_BEEF_CAFE_BABE {
            return Err("capture write/read round trip mismatch");
        }
        // 5. OBJECT_ATTRIBUTES + UNICODE_STRING capture strips OBJ_KERNEL_HANDLE.
        let chars: [u16; 2] = [u16::from(b'O'), u16::from(b'K')];
        // SAFETY: mapped user page.
        let str_buf = unsafe { base.add(0x100).cast::<u16>() };
        // SAFETY: mapped user page.
        unsafe { copy_to_caller(str_buf.cast(), &[b'O', 0, b'K', 0], PreviousMode::User) }
            .map_err(|_| "copy_to_caller failed for string")?;
        // SAFETY: mapped user page.
        let us_ptr = unsafe { base.add(0x120).cast::<UNICODE_STRING>() };
        // Poison the user slot first so we verify `write_unicode_string` zeroes padding.
        // SAFETY: mapped user page.
        unsafe { copy_to_caller(us_ptr.cast::<u8>(), &[0xAAu8; 16], PreviousMode::User) }
            .map_err(|_| "poison UNICODE_STRING failed")?;
        // SAFETY: selftest passes mapped user page under UserMode.
        let rq = unsafe { Requestor::from_mode(PreviousMode::User) };
        // SAFETY: `us_ptr` is a mapped user page in this test.
        let us_out = unsafe { UserOut::new(us_ptr, &rq) };
        us_out
            .write_unicode_string(UNICODE_STRING {
                Length: 4,
                MaximumLength: 4,
                Buffer: str_buf,
            })
            .map_err(|_| "write_unicode_string failed")?;
        let mut us_raw = [0u8; 16];
        // SAFETY: mapped user page.
        unsafe {
            copy_from_caller_raw(
                us_raw.as_mut_ptr(),
                us_ptr.cast::<u8>(),
                us_raw.len(),
                PreviousMode::User,
            )
        }
        .map_err(|_| "read back UNICODE_STRING raw bytes failed")?;
        if us_raw[4..8] != [0, 0, 0, 0] {
            return Err("write_unicode_string did not zero inter-field padding");
        }
        // Verify `write_iosb` zeroes inter-field padding as well.
        // SAFETY: mapped user page.
        let iosb_ptr = unsafe { base.add(0x130).cast::<IO_STATUS_BLOCK>() };
        // SAFETY: mapped user page.
        unsafe { copy_to_caller(iosb_ptr.cast::<u8>(), &[0xBBu8; 16], PreviousMode::User) }
            .map_err(|_| "poison IO_STATUS_BLOCK failed")?;
        // SAFETY: selftest passes mapped user page under UserMode.
        let rq_u = unsafe { Requestor::from_mode(PreviousMode::User) };
        // SAFETY: `iosb_ptr` is a mapped user page in this test.
        let iosb_out = unsafe { UserOut::new(iosb_ptr, &rq_u) };
        iosb_out
            .write_iosb(IO_STATUS_BLOCK {
                Status: STATUS_SUCCESS,
                Information: 0x1234,
            })
            .map_err(|_| "write_iosb failed")?;
        let mut iosb_raw = [0u8; 16];
        // SAFETY: mapped user page.
        unsafe {
            copy_from_caller_raw(
                iosb_raw.as_mut_ptr(),
                iosb_ptr.cast::<u8>(),
                iosb_raw.len(),
                PreviousMode::User,
            )
        }
        .map_err(|_| "read back IO_STATUS_BLOCK raw bytes failed")?;
        if iosb_raw[4..8] != [0, 0, 0, 0] {
            return Err("write_iosb did not zero inter-field padding");
        }
        // SAFETY: mapped user page.
        let oa_ptr = unsafe { base.add(0x140).cast::<OBJECT_ATTRIBUTES>() };
        let mut oa_bytes = [0u8; size_of::<OBJECT_ATTRIBUTES>()];
        let oa_size = u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX);
        oa_bytes[0..4].copy_from_slice(&oa_size.to_le_bytes());
        let name_off = offset_of!(OBJECT_ATTRIBUTES, ObjectName);
        if let Some(slot) = oa_bytes.get_mut(name_off..name_off.saturating_add(8)) {
            slot.copy_from_slice(&(us_ptr.addr() as u64).to_le_bytes());
        }
        let attr_off = offset_of!(OBJECT_ATTRIBUTES, Attributes);
        if let Some(slot) = oa_bytes.get_mut(attr_off..attr_off.saturating_add(4)) {
            slot.copy_from_slice(&(0x40u32 | OBJ_KERNEL_HANDLE).to_le_bytes());
        }
        // SAFETY: mapped user page.
        unsafe { copy_to_caller(oa_ptr.cast::<u8>(), &oa_bytes, PreviousMode::User) }
            .map_err(|_| "write OBJECT_ATTRIBUTES failed")?;
        // SAFETY: mapped user page under UserMode.
        let oa = unsafe { ddi::capture_object_attributes(oa_ptr, PreviousMode::User) }
            .map_err(|_| "capture_object_attributes failed")?
            .ok_or("capture_object_attributes returned None")?;
        if oa.attributes() != 0x40 || oa.name() != Some(&chars[..]) {
            return Err("capture_object_attributes did not strip OBJ_KERNEL_HANDLE or copy name");
        }
        // 6. Null `User*` must be harmless in every mode (including `KERNEL_MODE`).
        // SAFETY: selftest passes kernel stack locals only.
        let rq_kernel = unsafe { Requestor::kernel() };
        if UserIn::<i64>::null(&rq_kernel).read() != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err("UserIn::null(KERNEL_MODE).read() did not return STATUS_ACCESS_VIOLATION");
        }
        if UserIn::<i64>::null(&rq_kernel).read_opt() != Ok(None) {
            return Err("UserIn::null(KERNEL_MODE).read_opt() did not return Ok(None)");
        }
        if UserOut::<u32>::null(&rq_kernel).write(1)
            != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err(
                "UserOut::null(KERNEL_MODE).write() did not return STATUS_ACCESS_VIOLATION",
            );
        }
        if UserOut::<u32>::null(&rq_kernel).write_opt(1) != Ok(()) {
            return Err("UserOut::null(KERNEL_MODE).write_opt() did not return Ok(())");
        }
        if UserInOut::<u32>::null(&rq_kernel).read()
            != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
            || UserInOut::<u32>::null(&rq_kernel).into_out().write(1)
                != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err("UserInOut::null(KERNEL_MODE) did not return STATUS_ACCESS_VIOLATION");
        }
        let mut null_out_buf = UserOutBuf {
            ptr: core::ptr::null_mut(),
            len: Ok(0),
            rq: &rq_kernel,
        };
        if UserInBuf::null(&rq_kernel).read::<u64>()
            != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
            || UserInBuf::null(&rq_kernel).capture_bytes(1)
                != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
            || null_out_buf.write(0u64) != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
            || null_out_buf.copy_from_slice(&[1]) != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err("null User*Buf(KERNEL_MODE) did not return STATUS_ACCESS_VIOLATION");
        }
        // 7. Length bounds are enforced in `KERNEL_MODE` on `User*Buf`.
        let mut kbuf = [0u8; 8];
        // SAFETY: `kbuf` is a live 8-byte kernel stack array.
        let kin1 = unsafe { UserInBuf::new_result(kbuf.as_ptr(), Ok(8), &rq_kernel) };
        // SAFETY: `kbuf` is a live 8-byte kernel stack array.
        let kin2 = unsafe { UserInBuf::new_result(kbuf.as_ptr(), Ok(8), &rq_kernel) };
        // SAFETY: `kbuf` is a live 8-byte kernel stack array.
        let kin3 = unsafe { UserInBuf::new_result(kbuf.as_ptr(), Ok(8), &rq_kernel) };
        if kin1.copy_to_slice(&mut [0u8; 9]) != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
            || kin2.capture_bytes(9) != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
            || kin3.read::<u64>() != Ok(0)
        {
            return Err("UserInBuf kernel-mode bounds check failed");
        }
        // SAFETY: `kbuf` is a live 8-byte mutable kernel stack array.
        let mut kout = unsafe { UserOutBuf::new_result(kbuf.as_mut_ptr(), Ok(8), &rq_kernel) };
        if kout.write_at::<u64>(1, 0) != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
            || kout.copy_from_slice(&[0u8; 9]) != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err("UserOutBuf kernel-mode bounds check failed");
        }
        kout.write_at(4, 0x1122_3344u32)
            .map_err(|_| "UserOutBuf::write_at(4, u32) failed")?;
        if u32::from_le_bytes([kbuf[4], kbuf[5], kbuf[6], kbuf[7]]) != 0x1122_3344 {
            return Err("UserOutBuf::write_at(4, u32) wrote wrong bytes");
        }
        // 8. Verify DynLen error propagation, no silent caps, ProcessParams no clamp-up,
        //    UserOut::probe_write null rejection, and UserSelfDelimited null rejection.
        if UserOut::<u32>::null(&rq_kernel).probe_write(1)
            != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err(
                "UserOut::null(&rq_kernel).probe_write() did not return STATUS_ACCESS_VIOLATION",
            );
        }
        let tiny_max_len: u32 = 4;
        // SAFETY: `tiny_max_len` is a live readable u32 header.
        let tiny_pp = unsafe {
            UserCounted::<ProcessParamsSpec>::from_raw((&raw const tiny_max_len).cast(), &rq_kernel)
        };
        if tiny_pp.capture_full(usize::MAX) != Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH)) {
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
        if big_tg.capture_entries(64).err() != Some(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)) {
            return Err("UserCounted::<TokenGroupsSpec> did not enforce max_entries bound");
        }
        // SAFETY: `unmapped` is a non-null unmapped user pointer; UserMode probe rejects it.
        if unsafe { read::<u32>(unmapped, PreviousMode::User) }
            != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err(
                "read::<u32>(unmapped, USER_MODE) did not propagate STATUS_ACCESS_VIOLATION",
            );
        }
        // SAFETY: `kbuf` is non-null; deferred error is returned before any dereference.
        let deferred_in = unsafe {
            UserInBuf::new_result(
                kbuf.as_ptr(),
                Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH)),
                &rq_kernel,
            )
        };
        if deferred_in.read::<u32>() != Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH)) {
            return Err("UserInBuf did not propagate deferred length error");
        }
        // SAFETY: `kbuf` is non-null; deferred error is returned before any dereference.
        let mut deferred_out = unsafe {
            UserOutBuf::new_result(
                kbuf.as_mut_ptr(),
                Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH)),
                &rq_kernel,
            )
        };
        if deferred_out.write(0u32) != Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))
            || deferred_out.copy_from_slice(&[1])
                != Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))
        {
            return Err("UserOutBuf did not propagate deferred length error");
        }
        if (UserSelfDelimited {
            ptr: core::ptr::null(),
            rq: &rq_kernel,
        })
        .capture_sid()
        .is_ok()
            || (UserSelfDelimited {
                ptr: core::ptr::null(),
                rq: &rq_kernel,
            })
            .capture_acl()
            .is_ok()
            || (UserSelfDelimited {
                ptr: core::ptr::null(),
                rq: &rq_kernel,
            })
            .capture_sd()
            .is_ok()
        {
            return Err("UserSelfDelimited(null) accepted null pointer");
        }
        // 9. Verify `UserMsgOut` enforces capacity bounds in `KernelMode`, rejects null,
        //    and `capture_port_message` clamps reads to `CallerLayout::extent`.
        #[repr(C)]
        struct GuardedPortMsg {
            hdr: nk_ntabi::alpc::PORT_MESSAGE,
            payload: [u8; 8],
            sentinel: [u8; 8],
        }
        let pm_size = size_of::<nk_ntabi::alpc::PORT_MESSAGE>();
        let pm_plus_8 = pm_size.saturating_add(8);
        let pm_plus_4 = pm_size.saturating_add(4);
        let hdr = nk_ntabi::alpc::PORT_MESSAGE {
            DataLength: 8,
            TotalLength: u16::try_from(pm_plus_8).map_err(|_| "pm_size + 8 overflow")?,
            Type: 0,
            DataInfoOffset: 0,
            ClientId: nk_ntabi::user::CLIENT_ID {
                UniqueProcess: nk_ntabi::ob::Handle::NULL,
                UniqueThread: nk_ntabi::ob::Handle::NULL,
            },
            MessageId: 0x1234_5678,
            _pad: 0,
            ClientViewSizeOrCallbackId: 0,
        };
        if UserMsgOut::null(&rq_kernel).write_message(pm_plus_8, hdr, &[0x55; 8])
            != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
        {
            return Err("UserMsgOut::null did not return STATUS_ACCESS_VIOLATION");
        }
        let mut msg_slot = GuardedPortMsg {
            hdr: nk_ntabi::alpc::PORT_MESSAGE {
                DataLength: 0,
                TotalLength: 0,
                Type: 0,
                DataInfoOffset: 0,
                ClientId: nk_ntabi::user::CLIENT_ID {
                    UniqueProcess: nk_ntabi::ob::Handle::NULL,
                    UniqueThread: nk_ntabi::ob::Handle::NULL,
                },
                MessageId: 0xAAAA_AAAA,
                _pad: 0,
                ClientViewSizeOrCallbackId: 0,
            },
            payload: [0xAA; 8],
            sentinel: [0xCC; 8],
        };
        // SAFETY: `msg_slot.hdr` + `msg_slot.payload` is a live kernel buffer of `pm_size + 8` bytes.
        let too_small = unsafe { UserMsgOut::new(&raw mut msg_slot.hdr, &rq_kernel) };
        if too_small.write_message(pm_plus_4, hdr, &[0x55; 8])
            != Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL))
        {
            return Err("UserMsgOut::write_message did not reject oversized payload");
        }
        if msg_slot.hdr.MessageId != 0xAAAA_AAAA
            || msg_slot.payload != [0xAA; 8]
            || msg_slot.sentinel != [0xCC; 8]
        {
            return Err("UserMsgOut::write_message modified memory on STATUS_BUFFER_TOO_SMALL");
        }
        // SAFETY: `msg_slot.hdr` + `msg_slot.payload` is a live kernel buffer of `pm_size + 8` bytes.
        let fits = unsafe { UserMsgOut::new(&raw mut msg_slot.hdr, &rq_kernel) };
        fits.write_message(pm_plus_8, hdr, &[0x55; 8])
            .map_err(|_| "UserMsgOut::write_message failed for exact-capacity buffer")?;
        if msg_slot.hdr.MessageId != 0x1234_5678
            || msg_slot.payload != [0x55; 8]
            || msg_slot.sentinel != [0xCC; 8]
        {
            return Err("UserMsgOut::write_message wrote wrong bytes or corrupted sentinel");
        }
        let bad_extent_hdr = nk_ntabi::alpc::PORT_MESSAGE {
            DataLength: 100,
            TotalLength: u16::try_from(pm_size).map_err(|_| "pm_size overflow")?,
            ..hdr
        };
        // SAFETY: `bad_extent_hdr` is a live stack `PORT_MESSAGE`; `extent` equals `pm_size` so no
        // trailing bytes may be read.
        let bad_in = unsafe { UserIn::new(&raw const bad_extent_hdr, &rq_kernel) };
        let (cap_hdr, cap_payload) = bad_in
            .capture_port_message(512)
            .map_err(|_| "capture_port_message failed on header-only extent")?;
        if cap_hdr.DataLength != 100 || !cap_payload.is_empty() {
            return Err("capture_port_message did not clamp payload read to CallerLayout::extent");
        }
        // 10. Verify `CurrentThread::get()` / `CurrentProcess::get()` refuse
        //     high IRQL (`> DISPATCH_LEVEL`), `CurrentProcess` preserves
        //     `KTHREAD.Process` while attached, unattached `User*` rejects
        //     access while attached with `STATUS_ACCESS_VIOLATION`, and
        //     `UserHalf::attached(&Attached)` succeeds in the attached process.
        let (ct_hi, cp_hi) = crate::kcore::irql::at(nk_ntabi::pcr::HIGH_LEVEL, || {
            (
                thread::CurrentThread::get().is_some(),
                crate::process::process::CurrentProcess::get().is_some(),
            )
        });
        if ct_hi || cp_hi {
            return Err("CurrentThread/CurrentProcess::get succeeded above DISPATCH_LEVEL");
        }
        let own_proc = crate::process::process::CurrentProcess::get()
            .ok_or("no CurrentProcess in capture selftest")?;
        let other = crate::process::process::create_minimal(
            b"cap-att.exe",
            crate::process::process::system_ref(),
            false,
        )
        .map_err(|_| "create_minimal failed in capture selftest")?;
        // SAFETY: `PreviousMode::User` is the least-privileged mode; captures `own_proc` entry address space.
        let rq_entry = unsafe { Requestor::from_mode(PreviousMode::User) };
        let attach_res: Result<(), &'static str> =
            crate::process::process::with_attached_process(&other, |att| {
                let cp_inside = crate::process::process::CurrentProcess::get()
                    .ok_or("no CurrentProcess while attached")?;
                if !cp_inside.ptr_eq(&own_proc.reference()) {
                    return Err("CurrentProcess changed to attached process");
                }
                if !crate::process::process::in_address_space(&other) {
                    return Err("in_address_space false while attached");
                }
                let va_u = usize::try_from(va).map_err(|_| "va usize overflow")?;
                if UserHalf::new().user_in::<u32>(va_u).read()
                    != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
                {
                    return Err("UserHalf::new succeeded while attached");
                }
                // SAFETY: `va` is a user-range address; `rq_entry` was captured in `own_proc`.
                if unsafe { UserIn::<u32>::new(base.cast(), &rq_entry) }.read()
                    != Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
                {
                    return Err("outer UserIn succeeded while attached to foreign process");
                }
                let (other_va, _) = crate::memory::vm::allocate_in_current_process(
                    0,
                    crate::memory::PAGE_SIZE as u64,
                    crate::lib::memory::protect::MEM_COMMIT
                        | crate::lib::memory::protect::MEM_RESERVE,
                    crate::lib::memory::protect::PAGE_READWRITE,
                )
                .map_err(|_| "allocate in attached process failed")?;
                let other_u = usize::try_from(other_va).map_err(|_| "other_va usize overflow")?;
                let uh_att = UserHalf::attached(att);
                uh_att
                    .user_out::<u32>(other_u)
                    .write(0xCAFE_1234)
                    .map_err(|_| "UserHalf::attached write failed")?;
                let got = uh_att
                    .user_in::<u32>(other_u)
                    .read()
                    .map_err(|_| "UserHalf::attached read failed")?;
                if got != 0xCAFE_1234 {
                    return Err("UserHalf::attached read mismatch");
                }
                Ok(())
            });
        drop(other);
        attach_res?;
        Ok(())
    })();
    user::unmap_pages(va, 1);
    result
}
