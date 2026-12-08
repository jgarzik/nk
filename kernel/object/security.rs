//! The store of security descriptors, and the descriptor an object
//! carries in its header (`OBJECT_HEADER.SecurityDescriptor`).
//!
//! A stored descriptor is a self-relative copy in a pool block of its
//! own, counted, and there is one copy per distinct descriptor: logging
//! the same bytes again gives the same copy with more references
//! (`nk_object::descriptors`). File systems log the descriptors of their
//! files and hold the copies (`ObLogSecurityDescriptor`), as Windows
//! has them do. An object holds one reference to the copy in its
//! header, and whoever reads it takes another for as long as it looks,
//! so replacing an object's descriptor never frees one that is being
//! read.
//!
//! The store is under its own lock, held only to search a bucket's
//! chain and to link or unlink an entry: blocks are allocated before it
//! is taken and freed after it is dropped.
//!
//! The header's field points at the descriptor itself. On Windows it
//! is a fast reference, a pointer whose low four bits are a count; a
//! descriptor here is 16-byte aligned and the bits are zero.
//!
//! The field belongs to the object's own lock, the header's `Lock`
//! word, held with the IRQL at `DISPATCH_LEVEL` and only for as long
//! as it takes to read or swap a pointer and count a reference. The
//! word is where Windows has it; the hold is ranked and recorded like
//! a spin lock's, innermost of the locks at that level
//! (`doc/LOCKING.md`).
//!
//! Devices do not use this: a device's descriptor is in
//! `DEVICE_OBJECT.SecurityDescriptor`, where drivers can see it, as on
//! Windows (`io::device`).

#![allow(non_snake_case)]

use super::object;
use crate::kcore::{Rank, Ranked, SpinLock};
use crate::memory::pool;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::status::*;
use nk_object::descriptors::{Entry, Released, Store, hash_iter};

/// Pool tag of stored security descriptors, Windows' own for them.
const TAG: u32 = u32::from_le_bytes(*b"ObSc");

static STORE: SpinLock<Store> = SpinLock::new(Rank::Descriptors, Store::new());

#[cfg(feature = "selftest")]
/// Descriptors stored.
pub(crate) fn stored() -> usize {
    STORE.lock().len()
}

/// The stored copy of the `length` bytes at `descriptor`, with `bias`
/// references for the caller; `None` without memory. The bytes are
/// read once, into the block that becomes the stored copy if there is
/// none yet: the search runs on that copy, never on the caller's
/// memory.
///
/// # Safety
/// `descriptor` points to `length` readable bytes.
unsafe fn log(descriptor: *const u8, length: usize, bias: usize) -> Option<*mut u8> {
    if length == 0 || bias == 0 || bias > isize::MAX as usize {
        return None;
    }
    let total = size_of::<Entry>().checked_add(length)?;
    let block = pool::alloc(total, TAG).cast::<Entry>();
    if block.is_null() {
        return None;
    }
    let copy = Entry::descriptor(block);
    // SAFETY: `copy` points to `length` writable bytes in fresh `block`;
    // `descriptor` is readable for `length` bytes.
    unsafe { crate::arch::bytes::copy(copy, descriptor, length) };
    // SAFETY: `copy` was just initialized with `length` bytes and is uniquely owned.
    let h = unsafe { crate::foreign::ForeignSlice::from_raw(copy, length) }
        .map_or_else(|| hash_iter([]), |v| hash_iter(v.iter()));
    // SAFETY: `block` is a fresh 16-byte-aligned pool allocation sized for `Entry` + `length`.
    unsafe { block.write(Entry::new(h, length, bias as isize)) };
    // SAFETY: `block` holds an initialized `Entry` followed by `length` descriptor bytes.
    let stored = unsafe { STORE.lock().log(block, bias) };
    if stored != block {
        // SAFETY: `block` was not stored and is uniquely owned by this call.
        let freed = unsafe { pool::free(block.cast()) };
        debug_assert!(freed.is_ok());
    }
    Some(Entry::descriptor(stored))
}

/// A descriptor's count was not what its holder's reference implies.
/// Windows stops here too (a fast fail, bugcheck `0x139`).
fn corrupt() -> ! {
    crate::debug::bugcheck(format_args!(
        "0x00000139 KERNEL_SECURITY_CHECK_FAILURE: a security descriptor's reference count \
         went wrong (parameters 0xe, 0, 0, 0)"
    ))
}

/// Give up `count` references to a stored descriptor; the last one
/// takes it out of the store and frees it.
///
/// # Safety
/// `descriptor` is a stored descriptor and the caller owns `count` of
/// its references.
pub(super) unsafe fn release_many(descriptor: *mut u8, count: usize) {
    let entry = Entry::of(descriptor);
    // SAFETY: caller owns `count` references to stored descriptor `entry`.
    let released = unsafe { STORE.lock().release(entry, count) };
    // Free after dropping the store's lock: freeing takes the pool's lock.
    match released {
        Released::Kept => {}
        Released::Last => {
            // SAFETY: `entry` left `STORE` on the last reference and is uniquely owned.
            let freed = unsafe { pool::free(entry.cast()) };
            debug_assert!(freed.is_ok());
        }
        Released::TooMany => corrupt(),
    }
}

/// Give up a reference to a descriptor; the last one frees it.
///
/// # Safety
/// `descriptor` came from [`reference`] (or was an object's own) and
/// the caller owns one of its references.
pub(crate) unsafe fn release(descriptor: *mut u8) {
    // SAFETY: per the contract.
    unsafe { release_many(descriptor, 1) };
}

/// `ObLogSecurityDescriptor` (`ntoskrnl.exe` exports it; the kit's
/// headers do not declare it): the stored copy of a self-relative
/// security descriptor, the same copy for the same bytes, with
/// `ref_bias` references the caller gives up through
/// [`ObDereferenceSecurityDescriptor`]. The descriptor's length is what
/// [`RtlLengthSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtllengthsecuritydescriptor)
/// says. Nothing is written without memory
/// (`STATUS_INSUFFICIENT_RESOURCES`).
///
/// # Safety
/// `input` points to a self-relative security descriptor; `output`
/// points to room for a pointer.
pub(crate) unsafe extern "C" fn ObLogSecurityDescriptor(
    input: *const c_void,
    output: *mut *mut c_void,
    ref_bias: u32,
) -> NTSTATUS {
    if input.is_null() || output.is_null() || ref_bias == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `input` points to a self-relative security descriptor.
    let length = unsafe { crate::security::sd_length_raw(input) } as usize;
    if length == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `input` is readable for `length` bytes returned by `RtlLengthSecurityDescriptor`.
    match unsafe { log(input.cast(), length, ref_bias as usize) } {
        Some(stored) => {
            // SAFETY: caller guarantees `output` is writable.
            unsafe { output.write_unaligned(stored.cast()) };
            STATUS_SUCCESS
        }
        None => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// `ObReferenceSecurityDescriptor`: `count` more references to a stored
/// descriptor the caller already holds one to.
///
/// # Safety
/// `descriptor` is a stored descriptor the caller holds a reference
/// to.
pub(crate) unsafe extern "C" fn ObReferenceSecurityDescriptor(descriptor: *mut c_void, count: u32) {
    if descriptor.is_null() || count == 0 {
        return;
    }
    // SAFETY: per the contract.
    if !unsafe { Entry::add(Entry::of(descriptor.cast()), count as usize) } {
        corrupt();
    }
}

/// `ObDereferenceSecurityDescriptor`: give up `count` references to a
/// stored descriptor; with the last it leaves the store and is freed.
///
/// # Safety
/// `descriptor` is a stored descriptor and the caller owns `count` of
/// its references.
pub(crate) unsafe extern "C" fn ObDereferenceSecurityDescriptor(
    descriptor: *mut c_void,
    count: u32,
) {
    if descriptor.is_null() || count == 0 {
        return;
    }
    // SAFETY: per the contract.
    unsafe { release_many(descriptor.cast(), count as usize) };
}

/// Run `f` on the object's descriptor field with the object's lock
/// held.
///
/// # Safety
/// `body` is a live object the caller holds a reference to; the IRQL
/// is at most `DISPATCH_LEVEL`.
unsafe fn locked<R>(body: *mut u8, f: impl FnOnce(*mut *mut c_void) -> R) -> R {
    let header = object::header(body);
    // SAFETY: `header` is live for the duration of this call; `Lock` lives in the header.
    let lock = unsafe { &(*header).Lock };
    let hold = Ranked::enter(lock.as_ptr().addr(), Rank::ObjectHeader);
    while lock
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let sd_field = header
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::ob::OBJECT_HEADER,
            SecurityDescriptor
        ))
        .cast::<*mut c_void>();
    let result = f(sd_field);
    lock.store(0, Ordering::Release);
    drop(hold);
    result
}

/// Give an object the security descriptor `descriptor` (self-relative
/// bytes), in place of the one it has. `false` without memory, and
/// nothing changes.
///
/// # Safety
/// `body` is a live object the caller holds a reference to; the IRQL
/// is at most `DISPATCH_LEVEL`.
pub(crate) unsafe fn set(body: *mut u8, descriptor: &[u8]) -> bool {
    // SAFETY: the slice is readable for its length.
    let Some(new) = (unsafe { log(descriptor.as_ptr(), descriptor.len(), 1) }) else {
        return false;
    };
    let swap = |field: *mut *mut c_void| {
        // SAFETY: `field` points to the live header's `SecurityDescriptor` under `ObjectHeader`.
        unsafe { field.replace(new.cast()) }
    };
    // SAFETY: `body` is a live referenced object and IRQL <= `DISPATCH_LEVEL`.
    let old = unsafe { locked(body, swap) };
    // The old descriptor is released after the lock is dropped: freeing takes the pool's lock.
    if !old.is_null() {
        // SAFETY: `old` was replaced under `ObjectHeader` and is owned by this call.
        unsafe { release(old.cast()) };
    }
    true
}

/// Safe typed wrapper around [`set`] for an owned [`object::ObRef<T>`].
pub(crate) fn set_typed<T: object::TypedBody>(obj: &object::ObRef<T>, descriptor: &[u8]) -> bool {
    // SAFETY: `obj` owns a live OB reference to a `T::TYPE` object.
    unsafe { set(obj.as_ptr().cast(), descriptor) }
}

/// Atomically replace `body`'s security descriptor with `descriptor` only if
/// its current header pointer still equals `expected`. Returns `Ok(true)` on
/// swap, `Ok(false)` on concurrent mismatch (caller should retry), or `Err(())`
/// on OOM.
///
/// # Safety
/// `body` is a live object the caller holds a reference to; the IRQL is at
/// most `DISPATCH_LEVEL`.
pub(crate) unsafe fn compare_and_set(
    body: *mut u8,
    expected: *mut u8,
    descriptor: &[u8],
) -> Result<bool, ()> {
    // SAFETY: the slice is readable for its length.
    let Some(new) = (unsafe { log(descriptor.as_ptr(), descriptor.len(), 1) }) else {
        return Err(());
    };
    let cas = |field: *mut *mut c_void| {
        // SAFETY: `field` points to the live header's `SecurityDescriptor` under `ObjectHeader`.
        let cur = unsafe { field.read() }.cast::<u8>();
        if cur == expected {
            // SAFETY: `field` is uniquely locked under `ObjectHeader`.
            unsafe { field.write(new.cast()) };
            Ok(cur)
        } else {
            Err(())
        }
    };
    // SAFETY: `body` is a live referenced object and IRQL <= `DISPATCH_LEVEL`.
    // Release any displaced/unused descriptor AFTER dropping `ObjectHeader` (which ranks above `Pool`).
    let outcome = unsafe { locked(body, cas) };
    match outcome {
        Ok(old) => {
            if !old.is_null() {
                // SAFETY: `old` was replaced under `ObjectHeader`.
                unsafe { release(old) };
            }
            Ok(true)
        }
        Err(()) => {
            // SAFETY: `new` was not installed; release outside `ObjectHeader`.
            unsafe { release(new) };
            Ok(false)
        }
    }
}

/// Owned RAII reference to a stored self-relative security descriptor from
/// [`reference`]; calls [`release`] automatically on drop.
///
/// # Invariants
/// - `self.0` points to a live stored self-relative security descriptor
///   preceded by its `nk_object::descriptors::Entry`, with one owned `+1`
///   reference count released by `Drop`.
/// - Stored descriptors are immutable while referenced.
#[must_use = "dropping SdRef immediately releases the security descriptor reference"]
pub(crate) struct SdRef(*mut u8);

impl SdRef {
    /// Obtain a counted reference to `body`'s stored security descriptor, or
    /// `None` if the object has none.
    ///
    /// # Safety
    /// `body` is a live object the caller holds a reference to; IRQL <= `DISPATCH_LEVEL`.
    #[inline]
    pub(crate) unsafe fn get(body: *mut u8) -> Option<Self> {
        // SAFETY: per the contract.
        let p = unsafe { reference(body) };
        if p.is_null() { None } else { Some(Self(p)) }
    }

    /// Borrow the immutable self-relative security descriptor bytes.
    #[inline]
    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: `self` owns a positive reference to this immutable stored
        // descriptor for the lifetime of `&self`.
        unsafe { Entry::descriptor_bytes(self.0) }
    }
}

impl Drop for SdRef {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: owns one reference obtained from `reference`.
        unsafe { release(self.0) };
    }
}

/// The object's security descriptor, with a reference for the caller
/// to [`release`]; null if the object has none.
///
/// # Safety
/// As [`set`].
pub(crate) unsafe fn reference(body: *mut u8) -> *mut u8 {
    let take_ref = |field: *mut *mut c_void| {
        // SAFETY: `field` points to the live header's `SecurityDescriptor` under `ObjectHeader`.
        let descriptor = unsafe { field.read() }.cast::<u8>();
        if !descriptor.is_null() {
            // SAFETY: the object's own reference keeps `descriptor` alive while `ObjectHeader` is held.
            if !unsafe { Entry::add(Entry::of(descriptor), 1) } {
                corrupt();
            }
        }
        descriptor
    };
    // SAFETY: `body` is a live referenced object and IRQL <= `DISPATCH_LEVEL`.
    unsafe { locked(body, take_ref) }
}

/// The object is going: give up its own reference to its descriptor.
///
/// # Safety
/// `body` is an object nothing refers to any more.
pub(super) unsafe fn object_freed(body: *mut u8) {
    let header = object::header(body);
    // SAFETY: nobody else can reach `body` during teardown.
    let descriptor = unsafe { (*header).SecurityDescriptor };
    if !descriptor.is_null() {
        // SAFETY: releases the object's own reference to its stored descriptor.
        unsafe { release(descriptor.cast()) };
    }
}

/// `SECURITY_OPERATION_CODE` values passed to `ObjectType::security_procedure`.
pub(crate) const SET_SECURITY_DESCRIPTOR: u32 = 0;
pub(crate) const QUERY_SECURITY_DESCRIPTOR: u32 = 1;
pub(crate) const DELETE_SECURITY_DESCRIPTOR: u32 = 2;
pub(crate) const ASSIGN_SECURITY_DESCRIPTOR: u32 = 3;
/// `OWNER | GROUP | DACL | SACL | LABEL` security information bits.
pub(crate) const ALL_SECURITY_INFORMATION: u32 = 0x0000_001F;

/// Query an object's security descriptor via its registered
/// `OB_SECURITY_METHOD` (`QUERY_SECURITY_DESCRIPTOR`). Returns `Ok(None)` when
/// the object carries no security descriptor (`length == 0`).
///
/// # Safety
/// `body` must be a live referenced object compatible with `proc`.
pub(crate) unsafe fn query_via_procedure(
    body: *mut u8,
    proc: crate::kcore::seh::DriverFn<object::OB_SECURITY_METHOD>,
    information: u32,
) -> Result<Option<alloc::vec::Vec<u8>>, NTSTATUS> {
    let mut info = information;
    let mut needed = 0u32;
    let mut obj_sd = core::ptr::null_mut();
    // SAFETY: per the contract.
    let ty = unsafe { object::type_of(body) };
    let guard = ty.procedure_guard(proc, &crate::kcore::seh::Guard::Nothing);
    use crate::kcore::seh::DriverCall;
    // SAFETY: sizing query with null output buffer and zero length.
    let st = unsafe {
        proc.call(
            (
                body.cast(),
                QUERY_SECURITY_DESCRIPTOR,
                &raw mut info,
                core::ptr::null_mut(),
                &raw mut needed,
                &raw mut obj_sd,
                0,
                ty.generic_mapping(),
                nk_ntabi::io::KERNEL_MODE,
            ),
            guard,
        )
        .unwrap_or(STATUS_INVALID_PARAMETER)
    };
    if st == STATUS_SUCCESS && needed == 0 {
        return Ok(None);
    }
    if st != nk_ntabi::status::STATUS_BUFFER_TOO_SMALL {
        return Err(if st == STATUS_SUCCESS {
            STATUS_INVALID_PARAMETER
        } else {
            st
        });
    }
    let mut len = needed as usize;
    for _ in 0..4 {
        let Ok(mut buf) = crate::rt::try_vec_with_capacity::<u8>(len) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        buf.resize(len, 0);
        let ptr = buf.as_mut_ptr();
        let req_len = u32::try_from(len).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let (st2, cap, maybe_buf) =
            crate::kcore::seh::drop_on_unwind(core::cell::Cell::new(Some(buf)), |buf_slot| {
                let mut cap = req_len;
                // SAFETY: `buf_slot` owns `cap` writable bytes at `ptr` and frees them on SEH unwind.
                let st2 = unsafe {
                    proc.call(
                        (
                            body.cast(),
                            QUERY_SECURITY_DESCRIPTOR,
                            &raw mut info,
                            ptr.cast(),
                            &raw mut cap,
                            &raw mut obj_sd,
                            0,
                            ty.generic_mapping(),
                            nk_ntabi::io::KERNEL_MODE,
                        ),
                        guard,
                    )
                    .unwrap_or(STATUS_INVALID_PARAMETER)
                };
                let out = (st2 == STATUS_SUCCESS).then(|| buf_slot.take()).flatten();
                (st2, cap, out)
            });
        if st2 == nk_ntabi::status::STATUS_BUFFER_TOO_SMALL && (cap as usize) > len {
            len = cap as usize;
            continue;
        }
        if st2 != STATUS_SUCCESS {
            return Err(st2);
        }
        let mut buf = maybe_buf.unwrap_or_default();
        buf.truncate((cap as usize).min(buf.len()));
        return if buf.is_empty() {
            Ok(None)
        } else {
            Ok(Some(buf))
        };
    }
    Err(nk_ntabi::status::STATUS_BUFFER_TOO_SMALL)
}

/// Invoke `f` with the immutable bytes of `body`'s self-relative security
/// descriptor (or `None` if none), dispatching through
/// `ObjectType::security_procedure` when registered and using the default
/// `ob::security` store otherwise. Propagates security-procedure errors
/// rather than silently collapsing them to `None` (fail-closed).
///
/// # Safety
/// `body` must be a live referenced kernel object.
pub(crate) unsafe fn with_object_sd<R>(
    body: *mut u8,
    f: impl FnOnce(Option<&[u8]>) -> R,
) -> Result<R, NTSTATUS> {
    // SAFETY: per the contract.
    let ty = unsafe { object::type_of(body) };
    let proc = ty.security_procedure();
    if proc.is_some() {
        // SAFETY: `body` is a live referenced object of type `ty`.
        let copy = unsafe { query_via_procedure(body, proc, ALL_SECURITY_INFORMATION) }?;
        return Ok(f(copy.as_deref()));
    }
    // SAFETY: per the contract.
    let sd = unsafe { SdRef::get(body) };
    Ok(f(sd.as_ref().map(SdRef::bytes)))
}

/// [`ObGetObjectSecurity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obgetobjectsecurity):
/// retrieve the security descriptor of `object`. Objects with a custom
/// `ObjectType::security_procedure` copy into a pool block
/// (`*memory_allocated = 1`); other objects take a reference in the
/// deduplicated descriptor store (`*memory_allocated = 0`).
///
/// # Safety
/// `object` is a live referenced object; `security_descriptor` and
/// `memory_allocated` are writable.
pub(crate) unsafe extern "C" fn ObGetObjectSecurity(
    object: *mut c_void,
    security_descriptor: *mut *mut c_void,
    memory_allocated: *mut u8,
) -> NTSTATUS {
    if object.is_null() || security_descriptor.is_null() || memory_allocated.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let body = object.cast::<u8>();
    // SAFETY: caller guarantees `object` is a live referenced object.
    let proc = unsafe { object::type_of(body) }.security_procedure();
    if proc.is_some() {
        // SAFETY: `body` is a live referenced object compatible with `proc`.
        match unsafe { query_via_procedure(body, proc, ALL_SECURITY_INFORMATION) } {
            Ok(Some(copy)) => {
                let block = pool::alloc(copy.len(), TAG);
                if block.is_null() {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                // SAFETY: `block` is a fresh allocation of `copy.len()` bytes.
                unsafe { block.copy_from_nonoverlapping(copy.as_ptr(), copy.len()) };
                // SAFETY: caller guarantees `security_descriptor` is writable.
                unsafe { security_descriptor.write_unaligned(block.cast()) };
                // SAFETY: caller guarantees `memory_allocated` is writable.
                unsafe { memory_allocated.write(1) };
                return STATUS_SUCCESS;
            }
            Ok(None) => {}
            Err(st) => return st,
        }
    } else {
        // SAFETY: `body` is a live referenced object at IRQL <= `DISPATCH_LEVEL`.
        let sd = unsafe { reference(body) };
        if !sd.is_null() {
            // SAFETY: caller guarantees `security_descriptor` is writable.
            unsafe { security_descriptor.write_unaligned(sd.cast()) };
            // SAFETY: caller guarantees `memory_allocated` is writable.
            unsafe { memory_allocated.write(0) };
            return STATUS_SUCCESS;
        }
    }
    // Objects created without an explicit descriptor still carry Windows'
    // default self-relative security descriptor rather than a null pointer.
    let Some(default_sd) = crate::security::default_device_sd() else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: caller guarantees `security_descriptor` is writable.
    unsafe { security_descriptor.write_unaligned(default_sd.into_raw().cast()) };
    // SAFETY: caller guarantees `memory_allocated` is writable.
    unsafe { memory_allocated.write(1) };
    STATUS_SUCCESS
}

/// [`ObReleaseObjectSecurity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obreleaseobjectsecurity):
/// release a descriptor obtained from [`ObGetObjectSecurity`].
///
/// # Safety
/// `security_descriptor` and `memory_allocated` came from a matching
/// `ObGetObjectSecurity` call.
pub(crate) unsafe extern "C" fn ObReleaseObjectSecurity(
    security_descriptor: *mut c_void,
    memory_allocated: u8,
) {
    if security_descriptor.is_null() {
        return;
    }
    if memory_allocated != 0 {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        let freed = unsafe { pool::free(security_descriptor.cast()) };
        debug_assert!(freed.is_ok());
    } else {
        // SAFETY: per the contract, a reference from `reference`.
        unsafe { release(security_descriptor.cast()) };
    }
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// The object's descriptor, looked at and let go of again.
    ///
    /// # Safety
    /// As [`reference`].
    unsafe fn reference_and_release(body: *mut u8) -> *mut u8 {
        // SAFETY: `body` is a live referenced object at IRQL <= `DISPATCH_LEVEL`.
        let descriptor = unsafe { reference(body) };
        if !descriptor.is_null() {
            // SAFETY: releases the reference just obtained above.
            unsafe { release(descriptor) };
        }
        descriptor
    }

    /// A self-relative descriptor that names `owner` and nothing else.
    fn owned_by(owner: &[u8]) -> Result<alloc::vec::Vec<u8>, &'static str> {
        let parts = nk_security::Parts::try_from_slices(0, Some(owner), None, None, None)
            .map_err(|_| "invalid owner SID")?;
        let mut bytes = alloc::vec![0u8; parts.relative_length()];
        parts
            .write_relative(&mut bytes)
            .map(|_| bytes)
            .map_err(|_| "a descriptor could not be built")
    }

    /// Log a descriptor as a driver does; the stored copy, or null.
    fn logged(descriptor: &[u8], bias: u32) -> *mut u8 {
        let mut stored = core::ptr::dangling_mut::<c_void>();
        // SAFETY: a self-relative descriptor and a local for the result.
        let status =
            unsafe { ObLogSecurityDescriptor(descriptor.as_ptr().cast(), &raw mut stored, bias) };
        if status == STATUS_SUCCESS {
            stored.cast()
        } else {
            core::ptr::null_mut()
        }
    }

    /// The store as a file system uses it: the same bytes, wherever they
    /// are, give one stored copy, counted; other bytes another; the copy
    /// goes with its last reference and not before. Returns the
    /// descriptors logged.
    pub(crate) fn store_test() -> Result<u32, &'static str> {
        let first = owned_by(&nk_security::token::LOCAL_SYSTEM)?;
        let elsewhere = first.clone();
        let second = owned_by(&nk_security::token::ADMINISTRATORS)?;
        let (blocks, entries) = (pool::usage().blocks, stored());
        let one = logged(&first, 1);
        if one.is_null() {
            return Err("no memory for a descriptor");
        }
        let bytes = |at: *mut u8, len: usize| {
            #[expect(
                clippy::disallowed_methods,
                reason = "selftest verifies immutable NK-owned stored security descriptor bytes"
            )]
            // SAFETY: caller holds a reference to immutable stored descriptor `at` of `len` bytes.
            unsafe {
                core::slice::from_raw_parts(at, len)
            }
        };
        if one == first.as_ptr().cast_mut()
            || bytes(one, first.len()) != &first[..]
            || one as usize & 0xF != 0
        {
            // SAFETY: releases the reference acquired by `logged(&first, 1)`.
            unsafe { release(one) };
            return Err("logging did not give back an aligned copy of the descriptor");
        }
        // Three more references in one go, from other memory.
        let (again, other) = (logged(&elsewhere, 3), logged(&second, 1));
        let same = again == one && other != one && !other.is_null();
        if !same {
            // Each pointer is let go of as often as it was handed out.
            for (stored, count) in [(one, 1), (again, 3), (other, 1)] {
                if !stored.is_null() {
                    // SAFETY: releases `count` references owned by this test.
                    unsafe { ObDereferenceSecurityDescriptor(stored.cast(), count) };
                }
            }
            return Err("the same bytes did not give the same stored copy, or other bytes did");
        }
        let counted = (stored() == entries + 2, pool::usage().blocks == blocks + 2);
        // Five references to the first now: two more taken, six given
        // up, and it is still there for the seventh.
        // SAFETY: this test holds references to `one`.
        unsafe { ObReferenceSecurityDescriptor(one.cast(), 2) };
        // SAFETY: releases 2 references to `one` owned by this test.
        unsafe { ObDereferenceSecurityDescriptor(one.cast(), 2) };
        // SAFETY: releases 3 references to `one` owned by this test.
        unsafe { ObDereferenceSecurityDescriptor(one.cast(), 3) };
        let kept = stored() == entries + 2 && bytes(one, first.len()) == &first[..];
        // SAFETY: releases the final reference to `one`.
        unsafe { ObDereferenceSecurityDescriptor(one.cast(), 1) };
        let gone = stored() == entries + 1;
        // Stored afresh once it has gone.
        let anew = logged(&first, 1);
        let fresh = stored() == entries + 2;
        if !anew.is_null() {
            // SAFETY: releases the reference acquired by `logged(&first, 1)`.
            unsafe { ObDereferenceSecurityDescriptor(anew.cast(), 1) };
        }
        // SAFETY: releases the reference acquired by `logged(&second, 1)`.
        unsafe { ObDereferenceSecurityDescriptor(other.cast(), 1) };
        if counted != (true, true) {
            return Err("two distinct descriptors are not two entries in two blocks");
        }
        if !kept {
            return Err("a descriptor left the store while references remained");
        }
        if !gone || !fresh {
            return Err("a descriptor did not leave the store with its last reference");
        }
        if stored() != entries || pool::usage().blocks != blocks {
            return Err("the store kept a descriptor nothing refers to");
        }
        Ok(4)
    }

    static LOG_WRONG: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    static LOG_BYTES: core::sync::atomic::AtomicPtr<alloc::vec::Vec<u8>> =
        core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

    /// Threads on every processor log and let go of the same descriptor at
    /// once: while any holds it they all hold one copy, and it is gone
    /// when the last lets go. Returns the descriptors logged.
    pub(crate) fn store_smp_test() -> Result<u32, &'static str> {
        use crate::kcore::thread;
        const ROUNDS: u32 = 2000;
        fn body(_: usize) {
            // SAFETY: the test keeps the bytes until every thread has
            // ended.
            let bytes = unsafe { &*LOG_BYTES.load(Ordering::Acquire) };
            for _ in 0..ROUNDS {
                let stored = logged(bytes, 2);
                if stored.is_null() {
                    LOG_WRONG.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                #[expect(
                    clippy::disallowed_methods,
                    reason = "selftest verifies immutable NK-owned stored security descriptor bytes"
                )]
                // SAFETY: `stored` is an immutable stored descriptor this thread holds two references to.
                let stored_slice = unsafe { core::slice::from_raw_parts(stored, bytes.len()) };
                if stored_slice != &bytes[..] {
                    LOG_WRONG.fetch_add(1, Ordering::Relaxed);
                }
                // SAFETY: releases the first of two references held by this thread.
                unsafe { ObDereferenceSecurityDescriptor(stored.cast(), 1) };
                // SAFETY: releases the second reference held by this thread.
                unsafe { ObDereferenceSecurityDescriptor(stored.cast(), 1) };
            }
        }
        let mut bytes = owned_by(&nk_security::token::LOCAL_SYSTEM)?;
        let (blocks, entries, threads_before) = (pool::usage().blocks, stored(), thread::count());
        LOG_BYTES.store(&raw mut bytes, Ordering::Release);
        LOG_WRONG.store(0, Ordering::Relaxed);
        let processors = crate::kcore::smp::online_count();
        let threads = processors.max(2);
        // The threads read `bytes`: whether or not all of them could be
        // made, those that were have ended before it goes.
        let made = (0..threads).try_for_each(|n| {
            thread::create(body, 0, thread::NORMAL_PRIORITY, 1 << (n % processors)).map(|_| ())
        });
        thread::settle(threads_before);
        LOG_BYTES.store(core::ptr::null_mut(), Ordering::Release);
        made?;
        if LOG_WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a logged descriptor was not a copy of what was logged");
        }
        if stored() != entries || pool::usage().blocks != blocks {
            return Err("descriptors logged on several processors were left in the store");
        }
        Ok(u32::try_from(threads).unwrap_or(u32::MAX) * ROUNDS)
    }

    /// An object carries a descriptor in its header as a binary would find
    /// it; a reader's reference outlives a replacement; the object's going
    /// frees what it carried; and objects with equal descriptors share one
    /// stored copy.
    pub(crate) fn self_test() -> Result<(), &'static str> {
        use nk_ntabi::ob::{OBJECT_BODY, OBJECT_HEADER};
        let first = owned_by(&nk_security::token::LOCAL_SYSTEM)?;
        let second = owned_by(&nk_security::token::ADMINISTRATORS)?;
        let before = pool::usage().blocks;
        let body = object::create(&object::EVENT_TYPE, size_of::<nk_ntabi::ke::KEVENT>())
            .ok_or("no memory")?;
        let verdict = (|| {
            let field = || {
                let header = body.wrapping_sub(OBJECT_BODY).cast::<OBJECT_HEADER>();
                // SAFETY: `body` is a live object whose preceding `OBJECT_HEADER` is valid.
                unsafe { (*header).SecurityDescriptor }.cast::<u8>()
            };
            let bytes = |at: *mut u8, len: usize| {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "selftest verifies immutable NK-owned stored security descriptor bytes"
                )]
                // SAFETY: caller holds a reference to immutable stored descriptor `at`.
                unsafe {
                    core::slice::from_raw_parts(at, len)
                }
            };
            // SAFETY: `body` is a live referenced object.
            if !field().is_null() || !unsafe { reference(body) }.is_null() {
                return Err("a new object already has a security descriptor");
            }
            // SAFETY: `body` is a live referenced object.
            if !unsafe { set(body, &first) } {
                return Err("no memory for a descriptor");
            }
            // SAFETY: `body` is a live referenced object.
            let held = unsafe { reference(body) };
            if held.is_null() || held != field() || held as usize & 0xF != 0 {
                return Err("the header does not point at the descriptor, count bits clear");
            }
            if bytes(held, first.len()) != &first[..] || pool::usage().blocks != before + 2 {
                return Err("the object's descriptor is not a copy in one block of its own");
            }
            // Replaced while a reader holds the old one.
            // SAFETY: `body` is a live referenced object.
            if !unsafe { set(body, &second) } {
                // SAFETY: releases the reference acquired above.
                unsafe { release(held) };
                return Err("no memory for a descriptor");
            }
            // SAFETY: `body` is a live referenced object.
            let now = unsafe { reference(body) };
            let kept = bytes(held, first.len()) == &first[..] && pool::usage().blocks == before + 3;
            let replaced = now != held && bytes(now, second.len()) == &second[..];
            // SAFETY: releases the reference to `now` acquired above.
            unsafe { release(now) };
            // SAFETY: releases the reference to `held` acquired above.
            unsafe { release(held) };
            if !kept {
                return Err("a descriptor was freed while a reader held it");
            }
            if !replaced || pool::usage().blocks != before + 2 {
                return Err("replacing a descriptor did not leave the new one alone");
            }
            // A second object with the same descriptor shares the copy.
            let twin = object::create(&object::EVENT_TYPE, size_of::<nk_ntabi::ke::KEVENT>())
                .ok_or("no memory")?;
            // SAFETY: `twin` is a live referenced object created above.
            let shared = unsafe { set(twin, &second) } && {
                // SAFETY: `twin` is a live referenced object.
                let theirs = unsafe { reference(twin) };
                let same = theirs == field() && pool::usage().blocks == before + 3;
                // SAFETY: releases the reference acquired above.
                unsafe { release(theirs) };
                same
            };
            // SAFETY: releases the creating reference to `twin`.
            unsafe { object::dereference(twin) };
            // SAFETY: `body` is a live referenced object.
            if !shared || unsafe { reference_and_release(body) } != field() {
                return Err("two objects with one descriptor do not share its stored copy");
            }
            Ok(())
        })();
        // SAFETY: the creating reference.
        unsafe { object::dereference(body) };
        verdict?;
        if pool::usage().blocks != before {
            return Err("an object's descriptor outlived the object");
        }
        Ok(())
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
