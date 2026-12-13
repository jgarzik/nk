//! The requestor side of I/O: open a name, read, write, flush, send
//! control codes, close. This is what the system services
//! `NtCreateFile`, `NtCreateNamedPipeFile`, `NtCreateMailslotFile`,
//! `NtReadFile`, `NtWriteFile`, `NtFlushBuffersFile`,
//! `NtDeviceIoControlFile`, `NtFsControlFile` and `NtClose` do on
//! Windows, called both by the `Nt*`/`Zw*` system services (`io/zwfile.rs`)
//! and by kernel self-tests.
//!
//! An open resolves its name in the object namespace. The look-up stops
//! at a device; what is left of the path is the device's to parse, so
//! it goes to the driver in a create request as the new file object's
//! name. The create, and every later request on the file, is sent to
//! the top of the stack that device is in, in an IRP with a location
//! for each device of the stack ([`related_device`]). The file object is an object-manager object and the open
//! returns a handle to it. The handle's closing, when it is the last,
//! sends the driver a cleanup request; the last reference's going
//! sends the close request and lets go of the device.
//!
//! Each request is a real IRP sent to the driver's dispatch routine.
//! Buffers are passed the way the device or control code asks for:
//! buffered, direct, or neither. A request the driver pends is waited
//! for; it may also be started, cancelled, and waited for later
//! ([`Pending`]).
//!
//! The requestor owns the IRP: completion hands back the results and
//! signals, and the requestor frees the IRP once it has seen that. So a
//! request can be cancelled at any time before its requestor lets go,
//! completed or not.

mod info;
mod parse;
mod request;

pub(crate) use info::*;
pub(crate) use parse::*;
pub(crate) use request::*;

use super::device;
use crate::kcore;
use crate::object::object::ObRef;
use crate::object::{handle, object};
use crate::syscall::capture::{PreviousMode, Requestor};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// What a request came back with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IoResult {
    pub status: NTSTATUS,
    pub information: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IoError {
    NoMemory,
    /// The handle does not name an open file, or (for user mode) was
    /// not granted the access the request needs: the status says which.
    Handle(NTSTATUS),
    /// The driver returned something other than `STATUS_PENDING` without
    /// having completed the request, which the driver contract forbids.
    NotCompleted {
        dispatch_status: NTSTATUS,
    },
    /// The dispatch routine returned a different status than it completed
    /// the request with, which the driver contract forbids.
    StatusMismatch {
        dispatch_status: NTSTATUS,
        completed: NTSTATUS,
    },
    /// The I/O manager cannot use a buffer of the request: no driver
    /// saw it, and it fails with this status.
    Refused(NTSTATUS),
}

impl IoError {
    /// Canonical conversion of an I/O manager error to an `NTSTATUS`.
    /// Never turns a `StatusMismatch` or `NotCompleted` into a success status.
    pub(crate) fn status(self) -> NTSTATUS {
        match self {
            Self::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
            Self::Handle(s) | Self::Refused(s) => s,
            Self::NotCompleted { dispatch_status: s }
            | Self::StatusMismatch {
                dispatch_status: s, ..
            } => {
                if nt_error(s) {
                    s
                } else {
                    STATUS_UNSUCCESSFUL
                }
            }
        }
    }
}

/// The device a request on `file` is sent to: the top of the stack of
/// the file system's volume device, for a file opened on a mounted
/// volume, else of the stack the file's device is in
/// ([`IoGetRelatedDeviceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetrelateddeviceobject)).
/// The file stays counted on the device that was named.
///
/// # Safety
/// `file` must be an open file object.
pub(crate) unsafe fn related_device(file: *mut FILE_OBJECT) -> *mut DEVICE_OBJECT {
    // Honor `DeviceObjectHint` recorded in `NkFileExt` so creates and
    // subsequent requests route directly to the hinted device (bypassing
    // filters attached above it).
    // SAFETY: per the contract, `file` is an open `FILE_OBJECT` for this call.
    if let Some(ext) = unsafe { ext_raw(file) } {
        let hint = ext.device_hint.load(core::sync::atomic::Ordering::Acquire);
        if !hint.is_null() {
            return hint;
        }
    }
    // SAFETY: caller guarantees `file` is an open `FILE_OBJECT`.
    let vpb = unsafe { (*file).Vpb }.cast::<VPB>();
    if !vpb.is_null() {
        // SAFETY: `vpb` is held alive by the open `FILE_OBJECT`.
        let vol = unsafe { (*vpb).DeviceObject };
        if !vol.is_null() {
            // SAFETY: `vol` is the live mounted volume `DEVICE_OBJECT`.
            return unsafe { device::top(vol) };
        }
    }
    // SAFETY: caller guarantees `file` is an open `FILE_OBJECT` holding its `DeviceObject`.
    let dev = unsafe { (*file).DeviceObject };
    // SAFETY: `dev` is kept live by the open `FILE_OBJECT`.
    unsafe { device::top(dev) }
}

/// Atomically set `bits` in `(*file).Flags`, returning the previous flags value.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
#[inline]
pub(crate) unsafe fn set_file_flags(file: *mut FILE_OBJECT, bits: u32) -> u32 {
    // SAFETY: per the contract; `FILE_OBJECT.Flags` is `AtomicU32`.
    unsafe {
        (*file)
            .Flags
            .fetch_or(bits, core::sync::atomic::Ordering::AcqRel)
    }
}

/// Atomically clear `bits` in `(*file).Flags`.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
#[inline]
pub(crate) unsafe fn clear_file_flags(file: *mut FILE_OBJECT, bits: u32) {
    // SAFETY: per the contract; `FILE_OBJECT.Flags` is `AtomicU32`.
    unsafe {
        (*file)
            .Flags
            .fetch_and(!bits, core::sync::atomic::Ordering::AcqRel);
    }
}

/// Atomically replace bits masked by `mask` in `(*file).Flags` with `value`.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
#[inline]
pub(crate) unsafe fn update_file_flags(file: *mut FILE_OBJECT, mask: u32, value: u32) {
    // SAFETY: per the contract; `FILE_OBJECT.Flags` is `AtomicU32`.
    let flags = unsafe { &(*file).Flags };
    flags
        .try_update(
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
            |cur| Some((cur & !mask) | (value & mask)),
        )
        .ok();
}

///
/// Lives in the same pool block as `FILE_OBJECT`, invisible to drivers, and is
/// torn down in [`deleted`] **after** `IRP_MJ_CLOSE` completes so filters can
/// look up/remove contexts and read `TxnParameters` during close, and address
/// reuse can never inherit stale side-table state.
#[repr(C)]
pub(crate) struct NkFileExt {
    magic: u64,
    /// Counted OB reference to `DeviceObjectHint` (`IoCreateFileEx` /
    /// `IoCreateFileSpecifyDeviceObjectHint` / `IoCopyDeviceObjectHint`).
    // ATOMIC(protocol(Lock-Free Publication and Claims)): counted OB DeviceObjectHint pointer exchanged atomically
    pub device_hint: core::sync::atomic::AtomicPtr<DEVICE_OBJECT>,
    /// KTM `TXN_PARAMETER_BLOCK` pointer (`IoGetTransactionParameterBlock`).
    // ATOMIC(protocol(Lock-Free Publication and Claims)): KTM TXN_PARAMETER_BLOCK pointer published atomically
    pub txn_parameters: core::sync::atomic::AtomicPtr<c_void>,
    /// Per-file-object filter contexts (`FsRtl{Insert,Lookup,Remove}PerFileObjectContext`).
    pub contexts: kcore::SpinLock<Vec<usize>>,
    /// Per-file-object SFIO stream identifiers (`Io{Allocate,Get,Free}SfioStreamIdentifier`),
    /// storing `(signature_addr, owned PoolBlock)` pairs freed automatically in [`deleted`].
    pub sfio: kcore::SpinLock<Vec<(usize, crate::memory::pool::PoolBlock)>>,
    /// Target oplock key extracted from `IRP_MJ_CREATE` ECPs; synchronized by
    /// `fsrtl::oplock::OPLOCK_LOCK` and torn down in [`deleted`].
    oplock_key: core::cell::UnsafeCell<Option<[u8; 16]>>,
    /// Guards `FILE_OBJECT.IrpList` (intrusive list of in-flight async IRPs on
    /// this file object) at `Rank::FileIrps`.
    pub irp_lock: kcore::SpinLock<()>,
}

// SAFETY: `device_hint` and `txn_parameters` are atomic, `contexts` and `sfio`
// are guarded by their `SpinLock`s, and `oplock_key` is private and only
// accessed via `unsafe fn oplock_key_slot` under `OPLOCK_LOCK` or final teardown.
unsafe impl Sync for NkFileExt {}

/// Pool-aligned prefix size reserved in front of `FILE_OBJECT`'s `OBJECT_HEADER`.
pub(crate) const FILE_EXT_FRONT: usize = size_of::<NkFileExt>().next_multiple_of(16);

impl NkFileExt {
    fn new() -> Self {
        Self {
            magic: NK_FILE_EXT_MAGIC,
            device_hint: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            txn_parameters: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            contexts: kcore::SpinLock::new(kcore::Rank::TableLeaf, Vec::new()),
            sfio: kcore::SpinLock::new(kcore::Rank::TableLeaf, Vec::new()),
            oplock_key: core::cell::UnsafeCell::new(None),
            irp_lock: kcore::SpinLock::new(kcore::Rank::FileIrps, ()),
        }
    }

    /// Raw pointer to the per-file oplock key slot.
    ///
    /// # Safety
    /// Caller must hold `fsrtl::oplock::OPLOCK_LOCK` (or have exclusive access
    /// during final `FILE_OBJECT` teardown).
    pub(crate) unsafe fn oplock_key_slot(&self) -> *mut Option<[u8; 16]> {
        self.oplock_key.get()
    }
}

pub(super) const NK_FILE_EXT_MAGIC: u64 = u64::from_le_bytes(*b"NKFEXT01");

/// Allocate a `FILE_OBJECT` via the object manager and initialize its
/// `own_front` [`NkFileExt`] prefix.
pub(super) fn alloc_file_object() -> Option<*mut u8> {
    let body = object::create(&object::FILE_TYPE, size_of::<FILE_OBJECT>())?;
    // SAFETY: `FILE_TYPE` registered `own_front = FILE_EXT_FRONT` and `body` is a fresh `FILE_OBJECT`.
    let ext_ptr = unsafe { object::own_record(body) }.cast::<NkFileExt>();
    // SAFETY: `ext_ptr` points to `body`'s uninitialized `NkFileExt` prefix with exclusive access.
    unsafe { ext_ptr.write(NkFileExt::new()) };
    Some(body)
}

/// Return the [`NkFileExt`] prefix of a referenced `FILE_OBJECT`, tied to the
/// lifetime of the caller's [`ObRef`](object::ObRef).
#[allow(dead_code)]
pub(crate) fn ext(file: &object::ObRef<FILE_OBJECT>) -> Option<&NkFileExt> {
    // SAFETY: `file` holds a live reference keeping the `FILE_OBJECT` and its
    // `NkFileExt` prefix alive for the borrow's lifetime.
    unsafe { ext_raw(file.as_ptr()) }
}

/// Return the [`NkFileExt`] prefix of an NK-allocated `FILE_OBJECT`, or `None`
/// if `file` is null or not an OB-managed `FILE_OBJECT` (e.g. a driver's
/// stack-allocated dummy struct).
///
/// # Safety
/// The caller must hold a reference keeping `file` alive (and not in final
/// `deleted` teardown) for the entire lifetime `'a`.
pub(crate) unsafe fn ext_raw<'a>(file: *mut FILE_OBJECT) -> Option<&'a NkFileExt> {
    // SAFETY: `own_record_if_type` verifies via `pool::info` / header tag before dereferencing.
    let ptr =
        unsafe { object::own_record_if_type(file.cast(), &object::FILE_TYPE)? }.cast::<NkFileExt>();
    // SAFETY: per the contract, `file` stays alive for `'a`.
    let r = unsafe { &*ptr };
    (r.magic == NK_FILE_EXT_MAGIC).then_some(r)
}

/// Return the KTM `TXN_PARAMETER_BLOCK` pointer associated with `file`, or null.
///
/// # Safety
/// `file` must be null or a live `FILE_OBJECT` for the duration of this call.
pub(crate) unsafe fn txn_parameter_block(file: *mut FILE_OBJECT) -> *mut c_void {
    // SAFETY: per the contract.
    let Some(ext) = (unsafe { ext_raw(file) }) else {
        return core::ptr::null_mut();
    };
    ext.txn_parameters
        .load(core::sync::atomic::Ordering::Acquire)
}

crate::define_right!(FILE_OBJECT =>
    /// `FILE_READ_DATA` access right for [`crate::object::handle::lookup`].
    pub(crate) struct FileReadData = FILE_READ_DATA;
    /// `FILE_WRITE_DATA` access right for [`crate::object::handle::lookup`].
    pub(crate) struct FileWriteData = FILE_WRITE_DATA;
    /// `FILE_EXECUTE` access right for [`crate::object::handle::lookup`].
    pub(crate) struct FileExecute = 0x0020;
);

/// What a request made for user mode needs its handle to have been
/// granted, as the system service that makes the request on Windows
/// asks. Kernel mode's handle is asked for nothing.
/// Access rights required on a file handle for a request.
#[derive(Clone, Copy)]
pub(crate) enum Needs {
    /// Every right of the mask: `FILE_READ_DATA` to read, and for a
    /// control request what its code says (`ctl_access`).
    All(u32),
    /// At least one bit of the mask must be granted (e.g. `NtLockFile` /
    /// `NtUnlockFile` requiring `FILE_READ_DATA | FILE_WRITE_DATA`).
    Any(u32),
    /// To write (`may_write`).
    Write,
}

/// Windows `IopQueryOperationAccess` table for `NtQueryInformationFile`.
pub(super) const fn query_file_info_access(class: u32) -> u32 {
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    match class {
        // Classes Windows allows on any valid file handle (access mask 0).
        5   // FileStandardInformation
        | 6 // FileInternalInformation
        | 7 // FileEaInformation
        | 8 // FileAccessInformation
        | 9 // FileNameInformation
        | 14 // FilePositionInformation
        | 16 // FileModeInformation
        | 17 // FileAlignmentInformation
        | 22 // FileStreamInformation
        | 26 // FileMailslotQueryInformation
        | 28 // FileCompressionInformation
        | 46 // FileHardLinkInformation
        | 48 // FileNormalizedNameInformation
        | 54 // FileStandardLinkInformation
        | 59 // FileIdInformation
        | 73 // FileVolumeNameInformation
        => 0,
        _ => FILE_READ_ATTRIBUTES,
    }
}

/// Windows `IopSetOperationAccess` table for `NtSetInformationFile`.
pub(super) const fn set_file_info_access(class: u32) -> u32 {
    const DELETE: u32 = 0x0001_0000;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    match class {
        14 | 16 | 30 | 41 | 61 => 0,
        10 | 13 | 40 | 64 | 65 => DELETE,
        19 | 20 | 39 => FILE_WRITE_DATA,
        _ => FILE_WRITE_ATTRIBUTES,
    }
}

/// Windows `IopQueryFsOperationAccess` table for `NtQueryVolumeInformationFile`.
pub(super) const fn query_volume_info_access(class: u32) -> u32 {
    match class {
        6 => FILE_READ_DATA, // FileFsControlInformation
        _ => 0,
    }
}

/// Windows `IopSetFsOperationAccess` table for `NtSetVolumeInformationFile`.
pub(super) const fn set_volume_info_access(class: u32) -> u32 {
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    match class {
        2 | 6 | 8 => FILE_WRITE_DATA, // FileFsLabel / Control / ObjectId
        _ => FILE_WRITE_ATTRIBUTES,
    }
}

/// Access requirements for a read/write transfer.
pub(crate) fn transfer_needs(major: u8) -> Needs {
    if major == IRP_MJ_READ {
        Needs::All(FILE_READ_DATA)
    } else {
        Needs::Write
    }
}

/// Access requirements for a device or file-system control code.
pub(crate) fn control_needs(code: u32) -> Needs {
    Needs::All(ctl_access(code))
}

/// Resolve `handle` once into a referenced `FILE_OBJECT` (`ObRef`) and its
/// granted access mask, checking `needs` for `UserMode` callers.
pub(crate) fn reference_file_for_io(
    handle: u64,
    rq: &Requestor<'_>,
    needs: Needs,
) -> Result<(ObRef<FILE_OBJECT>, u32), NTSTATUS> {
    let granted = handle::lookup::<FILE_OBJECT, handle::NoAccess>(
        nk_ntabi::ob::Handle::from_u64(handle),
        rq,
    )?;
    let mask = granted.granted_access();
    // SAFETY: `granted` holds a live OB reference to `FILE_OBJECT`.
    let flags = unsafe {
        (*granted.as_ptr())
            .Flags
            .load(core::sync::atomic::Ordering::Acquire)
    };
    if rq.is_user() {
        match needs {
            Needs::All(req) if (mask & req) != req => {
                return Err(STATUS_ACCESS_DENIED);
            }
            Needs::Write if !may_write(mask, flags) => {
                return Err(STATUS_ACCESS_DENIED);
            }
            Needs::Any(req) if req != 0 && (mask & req) == 0 => {
                return Err(STATUS_ACCESS_DENIED);
            }
            _ => {}
        }
    }
    Ok((granted.into_inner(), mask))
}

/// The open file `handle` names, with a reference and its granted access
/// mask, for a request made on behalf of `rq` that needs `needs` of the
/// handle. User mode's handle without it is refused: `STATUS_ACCESS_DENIED`.
pub(super) fn file_for(
    handle: u64,
    rq: &Requestor<'_>,
    needs: Needs,
) -> Result<(*mut FILE_OBJECT, u32), IoError> {
    let (body, granted) = reference_file_for_io(handle, rq, needs).map_err(IoError::Handle)?;
    Ok((body.into_typed_raw(), granted))
}

/// A requestor's buffer, as a system service is given it: an address
/// and a length. Kernel mode's is trusted. User mode's is whatever the
/// requestor chose to say, and is used only through checks and
/// `mm::user::copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Buffer {
    inner: crate::syscall::capture::IoBuffer,
    pub(super) len: usize,
}

impl Buffer {
    /// No buffer: a null pointer and no length.
    pub(crate) const NONE: Self = Self {
        inner: crate::syscall::capture::IoBuffer::NONE,
        len: 0,
    };

    /// Construct from a read-only kernel slice. An empty slice is no buffer.
    pub(in crate::io) fn of(bytes: &[u8]) -> Self {
        let inner = crate::syscall::capture::IoBuffer::of(bytes);
        Self {
            len: inner.len(),
            inner,
        }
    }

    /// Construct from a writable kernel slice, preserving mutable provenance.
    pub(in crate::io) fn of_mut(bytes: &mut [u8]) -> Self {
        let inner = crate::syscall::capture::IoBuffer::of_mut(bytes);
        Self {
            len: inner.len(),
            inner,
        }
    }

    /// Construct from a length-bounded [`UserInBuf`](crate::syscall::capture::UserInBuf),
    /// deriving both pointer and length from the wrapper.
    pub(in crate::io) fn from_user_in(
        buf: crate::syscall::capture::UserInBuf<'_>,
    ) -> Result<Self, NTSTATUS> {
        let inner = buf.into_io_buffer()?;
        Ok(Self {
            len: inner.len(),
            inner,
        })
    }

    /// Construct from a length-bounded [`UserOutBuf`](crate::syscall::capture::UserOutBuf),
    /// deriving both pointer and length from the wrapper.
    pub(in crate::io) fn from_user_out(
        buf: crate::syscall::capture::UserOutBuf<'_>,
    ) -> Result<Self, NTSTATUS> {
        let inner = buf.into_io_buffer()?;
        Ok(Self {
            len: inner.len(),
            inner,
        })
    }

    /// Numeric address of the buffer (`0` when absent).
    #[inline(always)]
    pub(crate) fn addr(self) -> usize {
        self.inner.addr()
    }

    #[inline(always)]
    pub(super) fn ptr(self) -> *mut u8 {
        self.inner.ptr()
    }

    /// Fault-protected single-shot capture of the buffer into owned kernel memory.
    #[inline]
    pub(super) fn capture_bytes(
        self,
        rq: &crate::syscall::capture::Requestor<'_>,
    ) -> Result<Vec<u8>, NTSTATUS> {
        self.inner.capture_bytes(rq)
    }

    /// What Windows makes of a user-mode requestor's buffer that the
    /// I/O manager copies: a null pointer is no buffer, whatever length
    /// came with it.
    fn if_present(self) -> Self {
        let inner = self.inner.if_present();
        Self {
            len: inner.len(),
            inner,
        }
    }
}

/// Refuse a user-mode request whose buffer the I/O manager cannot use:
/// the status of the exception Windows' own probe raises and catches.
pub(super) const REFUSED: IoError = IoError::Refused(STATUS_ACCESS_VIOLATION);

/// Probe a user-mode requestor's buffer for reading: it lies in the
/// user range. Nothing is touched (`ProbeForRead`).
pub(super) fn probe_read(buffer: Buffer) -> Result<(), IoError> {
    buffer.inner.probe_read().map_err(|_| REFUSED)
}

/// Probe a user-mode requestor's buffer for writing: it lies in the
/// user range and every page of it can be written (`ProbeForWrite`).
pub(super) fn probe_write(buffer: Buffer) -> Result<(), IoError> {
    buffer.inner.probe_write().map_err(|_| REFUSED)
}

/// Copy a requestor's bytes into a system buffer: plainly from kernel
/// memory, through the copy that may fail from user memory.
///
/// # Safety
/// `system` has room for the buffer; a kernel-mode buffer is valid.
pub(super) unsafe fn copy_in(
    system: *mut u8,
    buffer: Buffer,
    mode: PreviousMode,
) -> Result<(), IoError> {
    // SAFETY: `system` has room for `buffer.len` bytes; `IoBuffer::copy_in`
    // routes user-range addresses through fault-safe copy even for `KernelMode`.
    unsafe { buffer.inner.copy_in(system, mode) }.map_err(|_| REFUSED)
}

/// Scoped RAII guard for a synchronous file object's per-file serialization
/// lock (`FILE_OBJECT.{Busy, Waiters, Lock}`, `IopAcquireFileObjectLock` /
/// `IopReleaseFileObjectLock`).
///
/// # Invariants
/// - `file` is a live `FILE_OBJECT` kept alive by the caller for the lifetime
///   of `self`.
/// - `(*file).Busy` is `1` (held by the current thread) until `Drop`.
#[must_use = "dropping FileObjectLock immediately releases FILE_OBJECT.Busy"]
pub(crate) struct FileObjectLock {
    file: *mut FILE_OBJECT,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl FileObjectLock {
    /// Acquire `file`'s per-file serialization lock (`IopAcquireFileObjectLock`).
    ///
    /// Uses a Dekker-ordered `SeqCst` double-check around `Waiters`, where each
    /// waiter exclusively owns its `+1`/`-1` balance (never decremented by
    /// `Drop`) so `Waiters` can never underflow under contention or alerts, and
    /// returns `STATUS_ALERTED` / `STATUS_USER_APC` promptly.
    ///
    /// # Safety
    /// `file` is a live `FILE_OBJECT` that stays alive until the returned guard
    /// is dropped.
    pub(crate) unsafe fn acquire(
        file: *mut FILE_OBJECT,
        mode: PreviousMode,
    ) -> Result<Self, NTSTATUS> {
        use core::sync::atomic::Ordering;
        // SAFETY: caller guarantees `file` is a live `FILE_OBJECT`.
        let alertable = unsafe { (*file).Flags.load(Ordering::Acquire) } & FO_ALERTABLE_IO != 0;
        let lock_ptr = file
            .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Lock))
            .cast();
        loop {
            // SAFETY: `file` is a live `FILE_OBJECT` kept alive by the caller.
            // SeqCst: pairs with `FileObjectLock::drop`'s store(Busy)/load(Waiters) Dekker.
            let acquired = unsafe {
                (*file)
                    .Busy
                    .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            }
            .is_ok();
            if acquired {
                return Ok(Self {
                    file,
                    _not_send: core::marker::PhantomData,
                });
            }
            // SAFETY: `file` is a live `FILE_OBJECT` kept alive by the caller.
            // SeqCst: pairs with `FileObjectLock::drop`'s store(Busy)/load(Waiters) Dekker.
            unsafe { (*file).Waiters.fetch_add(1, Ordering::SeqCst) };
            // SAFETY: `file` is a live `FILE_OBJECT` kept alive by the caller.
            // SeqCst: pairs with `FileObjectLock::drop`'s store(Busy)/load(Waiters) Dekker.
            let acquired_after = unsafe {
                (*file)
                    .Busy
                    .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            }
            .is_ok();
            if acquired_after {
                // SAFETY: `file` is a live `FILE_OBJECT`; balances the `fetch_add` above.
                // SeqCst: pairs with `FileObjectLock::drop`'s load(Waiters) Dekker.
                unsafe { (*file).Waiters.fetch_sub(1, Ordering::SeqCst) };
                return Ok(Self {
                    file,
                    _not_send: core::marker::PhantomData,
                });
            }
            // SAFETY: `lock_ptr` points to `file.Lock` which stays live while `file` is held.
            let st =
                unsafe { kcore::wait::wait_as(Some(lock_ptr), None, mode, alertable) } as NTSTATUS;
            // SAFETY: `file` is a live `FILE_OBJECT`; balances the `fetch_add` above.
            // SeqCst: pairs with `FileObjectLock::drop`'s load(Waiters) Dekker.
            unsafe { (*file).Waiters.fetch_sub(1, Ordering::SeqCst) };
            if st != STATUS_SUCCESS {
                return Err(st);
            }
        }
    }
}

impl Drop for FileObjectLock {
    fn drop(&mut self) {
        use core::sync::atomic::Ordering;
        // SAFETY: `self.file` stays live until `Drop` completes, and `self` owns `Busy`.
        // SeqCst: pairs with `FileObjectLock::acquire`'s fetch_add(Waiters)/CAS(Busy) Dekker.
        unsafe { (*self.file).Busy.store(0, Ordering::SeqCst) };
        // SAFETY: `self.file` stays live until `Drop` completes.
        // SeqCst: pairs with `FileObjectLock::acquire`'s fetch_add(Waiters)/CAS(Busy) Dekker.
        let waiters = unsafe { (*self.file).Waiters.load(Ordering::SeqCst) };
        if waiters > 0 {
            let lock_ptr = self
                .file
                .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Lock))
                .cast();
            // SAFETY: `lock_ptr` points to `self.file.Lock`, an initialized synchronization event.
            unsafe { kcore::wait::set_event_raw(lock_ptr, 0) };
        }
    }
}

/// Shared helper for `IoCreateStreamFileObject`, `IoCreateStreamFileObjectEx`,
/// and `IoCreateStreamFileObjectLite`.
///
/// # Safety
/// `file`, if not null, is an open file object; else `device` is a live device.
/// `file_handle`, if not null, is writable. At `PASSIVE_LEVEL`.
unsafe fn create_stream_file_object(
    file: *mut FILE_OBJECT,
    device: *mut DEVICE_OBJECT,
    lite: bool,
    file_handle: *mut *mut c_void,
) -> *mut FILE_OBJECT {
    let device = if file.is_null() {
        device
    } else {
        // SAFETY: caller guarantees non-null `file` is an open `FILE_OBJECT`.
        unsafe { (*file).DeviceObject }
    };
    let Some(body) = alloc_file_object() else {
        // SAFETY: raising `STATUS_INSUFFICIENT_RESOURCES` unwinds via SEH at `PASSIVE_LEVEL`.
        unsafe { crate::arch::seh::nk_entry_ExRaiseStatus(STATUS_INSUFFICIENT_RESOURCES) };
        unreachable!("ExRaiseStatus returned");
    };
    let stream = body.cast::<FILE_OBJECT>();
    // SAFETY: `device` is a live `DEVICE_OBJECT` referenced for `stream`'s lifetime.
    unsafe { device::reference(device) };
    // SAFETY: `device` is a live `DEVICE_OBJECT`.
    let vpb = unsafe { super::mount::reference_of_device(device) };
    const FILE_OBJECT_SIZE: i16 = {
        const { assert!(size_of::<FILE_OBJECT>() <= i16::MAX as usize) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "size_of::<FILE_OBJECT>() is compile-time asserted to fit in i16"
        )]
        {
            size_of::<FILE_OBJECT>() as i16
        }
    };
    // SAFETY: `stream` is a freshly allocated, exclusively owned `FILE_OBJECT`.
    unsafe { (*stream).Type = IO_TYPE_FILE };
    // SAFETY: `stream` is a freshly allocated, exclusively owned `FILE_OBJECT`.
    unsafe { (*stream).Size = FILE_OBJECT_SIZE };
    // SAFETY: `stream` is a freshly allocated, exclusively owned `FILE_OBJECT`.
    unsafe { (*stream).DeviceObject = device };
    // SAFETY: `stream` is a freshly allocated, exclusively owned `FILE_OBJECT`.
    unsafe { (*stream).Vpb = vpb.cast() };
    // SAFETY: `stream` is a freshly allocated, exclusively owned `FILE_OBJECT`.
    unsafe {
        (*stream).Flags.store(
            FO_STREAM_FILE | FO_HANDLE_CREATED,
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    let lock_ptr = stream
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Lock))
        .cast();
    // SAFETY: `lock_ptr` points to `stream.Lock` inside the freshly allocated `FILE_OBJECT`.
    unsafe {
        kcore::wait::init_event_raw(lock_ptr, crate::kcore::EventKind::Synchronization, false);
    }
    let event_ptr = stream
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Event))
        .cast();
    // SAFETY: `event_ptr` points to `stream.Event` inside the freshly allocated `FILE_OBJECT`.
    unsafe {
        kcore::wait::init_event_raw(event_ptr, crate::kcore::EventKind::Notification, false);
    }
    let irp_list = stream
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, IrpList))
        .cast::<LIST_ENTRY>();
    // SAFETY: `irp_list` points to `stream.IrpList` inside the freshly allocated `FILE_OBJECT`.
    unsafe { (*irp_list).Flink = irp_list };
    // SAFETY: `irp_list` points to `stream.IrpList` inside the freshly allocated `FILE_OBJECT`.
    unsafe { (*irp_list).Blink = irp_list };
    if !lite {
        let attributes = nk_object::handles::Attributes {
            inherit: false,
            protect_from_close: false,
        };
        // SAFETY: `stream` is the live `FILE_TYPE` object allocated above with 1 creation ref.
        let file_ref = unsafe { object::ObRef::<FILE_OBJECT>::adopt_typed(stream) };
        match handle::KernelHandle::open(&file_ref, 0, attributes) {
            Ok(handle) => {
                if !file_handle.is_null() {
                    let h = handle.into_handle().as_raw();
                    // SAFETY: caller guarantees non-null `file_handle` is writable.
                    unsafe { file_handle.write_unaligned(h) };
                }
            }
            Err(_) => {
                // SAFETY: `stream` is a live `FILE_OBJECT`.
                unsafe { clear_file_flags(stream, FO_HANDLE_CREATED) };
                if !file_handle.is_null() {
                    // SAFETY: caller guarantees non-null `file_handle` is writable.
                    unsafe { file_handle.write_unaligned(core::ptr::null_mut()) };
                }
            }
        }
        let _ = file_ref.into_typed_raw();
    }
    let vol_dev = if vpb.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: `vpb` is pinned by the reference taken in `reference_of_device` above.
        unsafe { (*vpb).DeviceObject }
    };
    super::fs::trace(format_args!(
        "stream file object {stream:p} (lite={lite}) on volume device {vol_dev:p}"
    ));
    stream
}

/// [`IoCreateStreamFileObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobject):
/// a file object a file system uses to cache a stream it keeps for
/// itself (a volume's metadata), on the device of `file` if one is
/// given, else on `device`, with that device's volume parameter block.
///
/// # Safety
/// `file`, if not null, is an open file object; else `device` is a live
/// device. At `PASSIVE_LEVEL`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateStreamFileObject(
    file: *mut FILE_OBJECT,
    device: *mut DEVICE_OBJECT,
) -> *mut FILE_OBJECT {
    // SAFETY: per the contract.
    unsafe { create_stream_file_object(file, device, false, core::ptr::null_mut()) }
}

/// [`IoCreateStreamFileObjectEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobjectex):
/// like [`IoCreateStreamFileObject`], optionally returning the open handle in
/// `file_handle` instead of closing it immediately.
///
/// # Safety
/// As [`IoCreateStreamFileObject`]; `file_handle` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateStreamFileObjectEx(
    file: *mut FILE_OBJECT,
    device: *mut DEVICE_OBJECT,
    file_handle: *mut *mut c_void,
) -> *mut FILE_OBJECT {
    // SAFETY: per the contract.
    unsafe { create_stream_file_object(file, device, false, file_handle) }
}

/// [`IoCreateStreamFileObjectLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobjectlite):
/// create a stream file object without creating a handle or sending
/// `IRP_MJ_CLEANUP`.
///
/// # Safety
/// As [`IoCreateStreamFileObject`].
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateStreamFileObjectLite(
    file: *mut FILE_OBJECT,
    device: *mut DEVICE_OBJECT,
) -> *mut FILE_OBJECT {
    // SAFETY: per the contract.
    unsafe { create_stream_file_object(file, device, true, core::ptr::null_mut()) }
}

/// Run `f` with a kernel-mode [`Requestor`] for internal `KernelFile` /
/// kernel-object file operations.
#[inline]
pub(super) fn with_kernel_rq<R>(f: impl FnOnce(&Requestor<'_>) -> R) -> R {
    // SAFETY: kernel-internal file operations run under `KernelMode` on
    // kernel-owned handles / system paths.
    let rq = unsafe { Requestor::kernel() };
    f(&rq)
}

/// Read an entire file from the NT namespace under `KernelMode` (for kernel
/// image/driver loading and system file reads).
pub(crate) fn read_kernel_file_bytes(path: &str) -> Result<Vec<u8>, NTSTATUS> {
    with_kernel_rq(|rq| read_file_bytes_as(path, rq))
}

/// Read an entire file from the NT namespace using `rq` for object
/// namespace and file-system/device DACL enforcement, keeping the
/// internal handle strictly kernel-only so user mode cannot close or hijack it.
pub(crate) fn read_file_bytes_as(path: &str, rq: &Requestor<'_>) -> Result<Vec<u8>, NTSTATUS> {
    const GENERIC_READ_SYNC: u32 = 0x8010_0000;
    const SHARE_READ_WRITE: u32 = 0x3;
    let req = OpenRequest {
        desired_access: GENERIC_READ_SYNC,
        share_access: SHARE_READ_WRITE,
        ..OpenRequest::new(path)
    };
    let (kf, _) = KernelFile::open(&req, rq)?;
    let mut std_info = [0u8; 24];
    kf.query_information(5, &mut std_info)
        .map_err(IoError::status)?;
    let eof = i64::from_le_bytes(std_info[8..16].try_into().unwrap_or([0; 8]));
    if eof <= 0 || eof > 64 * 1024 * 1024 {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    let Ok(total) = usize::try_from(eof) else {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    };
    let mut buf = Vec::new();
    if buf.try_reserve_exact(total).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    buf.resize(total, 0);
    let mut off = 0usize;
    while off < total {
        let chunk = (total - off).min(64 * 1024);
        match kf.read_at(off as i64, &mut buf[off..off + chunk]) {
            Ok(r) if r.information > 0 => off += r.information,
            Ok(_) => break,
            Err(e) => return Err(e.status()),
        }
    }
    buf.truncate(off);
    Ok(buf)
}

/// [`IoIsFileObjectIgnoringSharing`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioisfileobjectignoringsharing):
/// return `1` if `file_object` was marked with `IoSetFileObjectIgnoreSharing`,
/// `0` otherwise (`rdbss.sys`).
///
/// # Safety
/// `file_object` is null or a live `FILE_OBJECT`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoIsFileObjectIgnoringSharing(
    file_object: *const FILE_OBJECT,
) -> u8 {
    if file_object.is_null() {
        return 0;
    }
    // `FO_IGNORE_SHARING_ACCESS_CHECK` (`0x0080_0000` in `wdm.h` / `ntifs.h`).
    const FO_IGNORE_SHARING_ACCESS_CHECK: u32 = 0x0080_0000;
    // SAFETY: per caller contract.
    u8::from(unsafe {
        ((*file_object)
            .Flags
            .load(core::sync::atomic::Ordering::Acquire)
            & FO_IGNORE_SHARING_ACCESS_CHECK)
            != 0
    })
}

/// [`IoSetFileOrigin`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetfileorigin):
/// mark or clear `FO_REMOTE_ORIGIN` on `file_object` (`mrxsmb20.sys`).
///
/// # Safety
/// `file_object` is null or a live writable `FILE_OBJECT`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoSetFileOrigin(
    file_object: *mut FILE_OBJECT,
    remote: u8,
) -> NTSTATUS {
    if file_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    const FO_REMOTE_ORIGIN: u32 = 0x0100_0000;
    if remote != 0 {
        // SAFETY: caller guarantees non-null `file_object` is a live writable `FILE_OBJECT`.
        unsafe { set_file_flags(file_object, FO_REMOTE_ORIGIN) };
    } else {
        // SAFETY: caller guarantees non-null `file_object` is a live writable `FILE_OBJECT`.
        unsafe { clear_file_flags(file_object, FO_REMOTE_ORIGIN) };
    }
    STATUS_SUCCESS
}
