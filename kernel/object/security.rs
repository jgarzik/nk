//! The store of security descriptors, and the descriptor an object
//! carries in its header (`OBJECT_HEADER.SecurityDescriptor`).
//!
//! A stored descriptor is a self-relative copy in a pool block of its
//! own, counted, and there is one copy per distinct descriptor: logging
//! the same bytes again gives the same copy with more references
//! (`crate::lib::object::descriptors`). File systems log the descriptors of
//! their files and hold the copies (`ObLogSecurityDescriptor`), as Windows has
//! them do. An object holds one reference to the copy in its header, and
//! whoever reads it takes another for as long as it looks, so replacing an
//! object's descriptor never frees one that is being read.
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
pub(super) use crate::kcore::{Rank, Ranked, SpinLock};
use crate::lib::object::descriptors::{Entry, Released, Store, hash_iter};
pub(super) use crate::memory::pool;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::status::*;

/// Pool tag of stored security descriptors, Windows' own for them.
pub(super) const TAG: u32 = u32::from_le_bytes(*b"ObSc");

static STORE: SpinLock<Store> = SpinLock::new(Rank::Descriptors, Store::new());

#[cfg(feature = "selftest")]
/// Descriptors stored.
pub(crate) fn stored() -> usize {
    STORE.lock().len()
}

/// Like [`log`], but validates the copied self-relative security descriptor
/// inside the freshly owned pool block before inserting it into `STORE`.
/// Rejects malformed or concurrently mutated descriptors with
/// `STATUS_INVALID_SECURITY_DESCR` so no out-of-bounds descriptor can ever
/// enter the shared store.
///
/// # Safety
/// `descriptor` points to `length` readable bytes.
pub(super) unsafe fn log_validated(
    descriptor: *const u8,
    length: usize,
    bias: usize,
) -> Result<*mut u8, NTSTATUS> {
    if length < crate::lib::security::RELATIVE_HEADER || bias == 0 || bias > isize::MAX as usize {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(total) = size_of::<Entry>().checked_add(length) else {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    };
    let Ok(mut block_owner) = pool::PoolBlock::try_alloc(total, TAG) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let block = block_owner.as_mut_ptr().cast::<Entry>();
    let copy = Entry::descriptor(block);
    // SAFETY: `copy` points to `length` writable bytes in fresh `block`;
    // `descriptor` is readable for `length` bytes.
    unsafe { crate::arch::bytes::copy(copy, descriptor, length) };
    // SAFETY: `copy` was just initialized with `length` bytes and is uniquely owned.
    let h = unsafe { crate::foreign::ForeignSlice::from_raw(copy, length) }
        .map_or_else(|| hash_iter([]), |v| hash_iter(v.iter()));
    // SAFETY: `block` is a fresh 16-byte-aligned pool allocation sized for `Entry` + `length`.
    unsafe { block.write(Entry::new(h, length, bias as isize)) };
    // SAFETY: `block_owner` is uniquely owned and initialized for `length` bytes.
    let copied = unsafe { Entry::descriptor_bytes(copy) };
    if !crate::lib::security::valid_relative_sd(copied, 0) {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    // SAFETY: `block` holds a validated `Entry` followed by `length` descriptor bytes.
    let stored = unsafe { STORE.lock().log(block, bias) };
    if stored == block {
        let _ = block_owner.into_raw();
    }
    Ok(Entry::descriptor(stored))
}

/// The stored copy of the `length` bytes at `descriptor`, with `bias`
/// references for the caller; `None` without memory. The bytes are
/// read once, into the block that becomes the stored copy if there is
/// none yet: the search runs on that copy, never on the caller's
/// memory.
///
/// # Safety
/// `descriptor` points to `length` readable bytes.
pub(super) unsafe fn log(descriptor: *const u8, length: usize, bias: usize) -> Option<*mut u8> {
    if length == 0 || bias == 0 || bias > isize::MAX as usize {
        return None;
    }
    let total = size_of::<Entry>().checked_add(length)?;
    let mut block_owner = pool::PoolBlock::try_alloc(total, TAG).ok()?;
    let block = block_owner.as_mut_ptr().cast::<Entry>();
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
    if stored == block {
        let _ = block_owner.into_raw();
    }
    Some(Entry::descriptor(stored))
}

/// A descriptor's count was not what its holder's reference implies.
/// Windows stops here too (a fast fail, bugcheck `0x139`).
pub(super) fn corrupt() -> ! {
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
            drop(unsafe { pool::PoolBlock::adopt(entry.cast()) });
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

/// Run `f` on the object's descriptor field with the object's lock
/// held.
///
/// # Safety
/// `body` is a live object the caller holds a reference to; the IRQL
/// is at most `DISPATCH_LEVEL`.
unsafe fn locked<R>(body: *mut u8, f: impl FnOnce(*mut *mut c_void) -> R) -> R {
    let header = object::header!(body);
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
///   preceded by its `crate::lib::object::descriptors::Entry`, with one owned
///   `+1` reference count released by `Drop`.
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
    let header = object::header!(body);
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
) -> Result<Option<alloc::vec::Vec<u8>>, NtError> {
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
        return Err(NtError::try_from(st).unwrap_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)));
    }
    let mut len = needed as usize;
    for _ in 0..4 {
        let Ok(mut buf) = crate::rt::try_vec_with_capacity::<u8>(len) else {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        buf.resize(len, 0);
        let ptr = buf.as_mut_ptr();
        let req_len =
            u32::try_from(len).map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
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
                let out = nt_success(st2).then(|| buf_slot.take()).flatten();
                (st2, cap, out)
            });
        if st2 == nk_ntabi::status::STATUS_BUFFER_TOO_SMALL && (cap as usize) > len {
            len = cap as usize;
            continue;
        }
        NtSuccess::from_status(st2)?;
        let mut buf = maybe_buf.unwrap_or_default();
        buf.truncate((cap as usize).min(buf.len()));
        return if buf.is_empty() {
            Ok(None)
        } else {
            Ok(Some(buf))
        };
    }
    Err(nk_ntabi::nt_err!(nk_ntabi::status::STATUS_BUFFER_TOO_SMALL))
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
) -> Result<R, NtError> {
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
        let parts = crate::lib::security::Parts::try_from_slices(0, Some(owner), None, None, None)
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
        let status = unsafe {
            crate::object::exports::ObLogSecurityDescriptor(
                descriptor.as_ptr().cast(),
                &raw mut stored,
                bias,
            )
        };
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
        let first = owned_by(&crate::lib::security::token::LOCAL_SYSTEM)?;
        let elsewhere = first.clone();
        let second = owned_by(&crate::lib::security::token::ADMINISTRATORS)?;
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
                    unsafe {
                        crate::object::exports::ObDereferenceSecurityDescriptor(
                            stored.cast(),
                            count,
                        )
                    };
                }
            }
            return Err("the same bytes did not give the same stored copy, or other bytes did");
        }
        let counted = (stored() == entries + 2, pool::usage().blocks == blocks + 2);
        // Five references to the first now: two more taken, six given
        // up, and it is still there for the seventh.
        // SAFETY: this test holds references to `one`.
        unsafe { crate::object::exports::ObReferenceSecurityDescriptor(one.cast(), 2) };
        // SAFETY: releases 2 references to `one` owned by this test.
        unsafe { crate::object::exports::ObDereferenceSecurityDescriptor(one.cast(), 2) };
        // SAFETY: releases 3 references to `one` owned by this test.
        unsafe { crate::object::exports::ObDereferenceSecurityDescriptor(one.cast(), 3) };
        let kept = stored() == entries + 2 && bytes(one, first.len()) == &first[..];
        // SAFETY: releases the final reference to `one`.
        unsafe { crate::object::exports::ObDereferenceSecurityDescriptor(one.cast(), 1) };
        let gone = stored() == entries + 1;
        // Stored afresh once it has gone.
        let anew = logged(&first, 1);
        let fresh = stored() == entries + 2;
        if !anew.is_null() {
            // SAFETY: releases the reference acquired by `logged(&first, 1)`.
            unsafe { crate::object::exports::ObDereferenceSecurityDescriptor(anew.cast(), 1) };
        }
        // SAFETY: releases the reference acquired by `logged(&second, 1)`.
        unsafe { crate::object::exports::ObDereferenceSecurityDescriptor(other.cast(), 1) };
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
        // A valid self-relative descriptor with a hidden SACL (`SE_SACL_PRESENT`
        // clear) and a DACL placed behind it must be logged up to the furthest
        // referenced part, not truncated to the sum of present part lengths.
        {
            let mut gapped = alloc::vec![0u8; 76];
            gapped[0] = 1;
            gapped[2..4].copy_from_slice(&(0x8004u16).to_le_bytes()); // SELF_RELATIVE | DACL_PRESENT
            gapped[12..16].copy_from_slice(&20u32.to_le_bytes()); // Sacl offset (not present)
            gapped[16..20].copy_from_slice(&48u32.to_le_bytes()); // Dacl offset
            for (at, ace_type) in [(20usize, 2u8), (48usize, 0u8)] {
                gapped[at] = 2; // ACL_REVISION
                gapped[at + 2..at + 4].copy_from_slice(&28u16.to_le_bytes());
                gapped[at + 4..at + 6].copy_from_slice(&1u16.to_le_bytes());
                gapped[at + 8] = ace_type;
                gapped[at + 10..at + 12].copy_from_slice(&20u16.to_le_bytes());
                gapped[at + 12..at + 16].copy_from_slice(&0x1Fu32.to_le_bytes());
                gapped[at + 16..at + 28]
                    .copy_from_slice(&crate::lib::security::token::LOCAL_SYSTEM);
            }
            let logged_gap = logged(&gapped, 1);
            if logged_gap.is_null() {
                return Err("ObLogSecurityDescriptor refused a valid gapped descriptor");
            }
            // SAFETY: `logged_gap` is an immutable stored descriptor we hold 1 ref to.
            let gap_slice = unsafe { Entry::descriptor_bytes(logged_gap) };
            let gap_ok = gap_slice.len() == gapped.len()
                && gap_slice == &gapped[..]
                && crate::lib::security::valid_relative_sd(gap_slice, 0)
                && crate::lib::security::parse_relative(gap_slice).is_some();
            // SAFETY: releases the reference acquired above.
            unsafe {
                crate::object::exports::ObDereferenceSecurityDescriptor(logged_gap.cast(), 1)
            };
            if !gap_ok {
                return Err("ObLogSecurityDescriptor truncated a gapped self-relative descriptor");
            }
            // An absolute security descriptor (as passed by `tcpip.sys`) is
            // converted into a validated self-relative stored descriptor.
            let abs_owner = crate::lib::security::token::LOCAL_SYSTEM;
            let abs = nk_ntabi::se::SECURITY_DESCRIPTOR {
                Revision: 1,
                Sbz1: 0,
                Control: crate::lib::security::SE_DACL_PRESENT,
                Owner: abs_owner.as_ptr().cast_mut().cast(),
                Group: core::ptr::null_mut(),
                Sacl: core::ptr::null_mut(),
                Dacl: core::ptr::null_mut(),
            };
            let mut abs_stored = core::ptr::null_mut();
            // SAFETY: `abs` is a valid absolute security descriptor on the stack.
            let abs_st = unsafe {
                crate::object::exports::ObLogSecurityDescriptor(
                    (&raw const abs).cast(),
                    &raw mut abs_stored,
                    1,
                )
            };
            if abs_st != STATUS_SUCCESS || abs_stored.is_null() {
                return Err("ObLogSecurityDescriptor refused a valid absolute descriptor");
            }
            // SAFETY: `abs_stored` is an immutable stored descriptor we hold 1 ref to.
            let abs_slice = unsafe { Entry::descriptor_bytes(abs_stored.cast()) };
            let abs_ok = crate::lib::security::valid_relative_sd(abs_slice, 0)
                && crate::lib::security::parse_relative(abs_slice)
                    .is_some_and(|p| p.owner() == Some(&abs_owner[..]));
            // SAFETY: releases the reference acquired above.
            unsafe {
                crate::object::exports::ObDereferenceSecurityDescriptor(abs_stored, 1);
            }
            if !abs_ok {
                return Err("ObLogSecurityDescriptor did not normalize absolute descriptor");
            }
            // Malformed descriptors (bad revision, offset inside header,
            // unaligned offset, and corrupt ACL with AceCount=1 in an 8-byte ACL)
            // must be rejected without leaking or inserting into STORE.
            let mut bad_rev = first.clone();
            bad_rev[0] = 2;
            let mut bad_off = alloc::vec![0u8; 40];
            bad_off[0] = 1;
            bad_off[2..4].copy_from_slice(&0x8000u16.to_le_bytes());
            bad_off[4..8].copy_from_slice(&16u32.to_le_bytes());
            let mut unaligned = alloc::vec![0u8; 36];
            unaligned[0] = 1;
            unaligned[2..4].copy_from_slice(&0x8000u16.to_le_bytes());
            unaligned[4..8].copy_from_slice(&22u32.to_le_bytes());
            unaligned[22..34].copy_from_slice(&crate::lib::security::token::LOCAL_SYSTEM);
            let mut corrupt_acl = alloc::vec![0u8; 28];
            corrupt_acl[0] = 1;
            corrupt_acl[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
            corrupt_acl[16..20].copy_from_slice(&20u32.to_le_bytes());
            corrupt_acl[20] = 2; // ACL_REVISION
            corrupt_acl[22..24].copy_from_slice(&8u16.to_le_bytes()); // AclSize=8
            corrupt_acl[24..26].copy_from_slice(&1u16.to_le_bytes()); // AceCount=1 (overflows AclSize)
            for bad in [&bad_rev, &bad_off, &unaligned, &corrupt_acl] {
                let p = logged(bad, 1);
                if !p.is_null() {
                    // SAFETY: clean up unexpected stored descriptor before reporting failure.
                    unsafe { crate::object::exports::ObDereferenceSecurityDescriptor(p.cast(), 1) };
                    return Err("ObLogSecurityDescriptor accepted a malformed descriptor");
                }
            }
        }
        if stored() != entries || pool::usage().blocks != blocks {
            return Err("rejected descriptors leaked entries or pool blocks");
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
                unsafe {
                    crate::object::exports::ObDereferenceSecurityDescriptor(stored.cast(), 1)
                };
                // SAFETY: releases the second reference held by this thread.
                unsafe {
                    crate::object::exports::ObDereferenceSecurityDescriptor(stored.cast(), 1)
                };
            }
        }
        let mut bytes = owned_by(&crate::lib::security::token::LOCAL_SYSTEM)?;
        let (blocks, entries, threads_before) = (pool::usage().blocks, stored(), thread::count());
        LOG_BYTES.store(&raw mut bytes, Ordering::Release);
        LOG_WRONG.store(0, Ordering::Relaxed);
        let processors = crate::kcore::smp::online_count();
        let threads = processors.max(2);
        // The threads read `bytes`: whether or not all of them could be
        // made, those that were have ended before it goes.
        let made = (0..threads).try_for_each(|n| {
            thread::create_on_cpu(body, 0, thread::NORMAL_PRIORITY, n % processors).map(|_| ())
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
        // Concurrent TOCTOU check: one thread flips an owner offset between
        // valid (20) and corrupt (16, inside the header) while another logs it;
        // every stored descriptor returned must pass post-copy validation.
        static TOCTOU_STOP: core::sync::atomic::AtomicBool =
            core::sync::atomic::AtomicBool::new(false);
        static TOCTOU_BUF: core::sync::atomic::AtomicPtr<u8> =
            core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
        fn mutator(_: usize) {
            let base = TOCTOU_BUF.load(Ordering::Acquire);
            // SAFETY: `base` points to the 32-byte owner-only SD kept live until settle.
            let off_slot =
                unsafe { &*base.wrapping_add(4).cast::<core::sync::atomic::AtomicU32>() };
            let mut toggle = false;
            while !TOCTOU_STOP.load(Ordering::Acquire) {
                off_slot.store(if toggle { 20 } else { 16 }, Ordering::Relaxed);
                toggle = !toggle;
            }
        }
        let mut toctou_sd = owned_by(&crate::lib::security::token::LOCAL_SYSTEM)?;
        // Keep raw pointer without forming `&[u8]` while `mutator` writes atomically.
        let toctou_ptr = toctou_sd.as_mut_ptr();
        TOCTOU_BUF.store(toctou_ptr, Ordering::Release);
        TOCTOU_STOP.store(false, Ordering::Release);
        let tb = thread::count();
        let made_mut = thread::create_on_cpu(
            mutator,
            0,
            thread::NORMAL_PRIORITY,
            if processors > 1 { 1 } else { 0 },
        );
        let mut bad_stored = false;
        if made_mut.is_ok() {
            for _ in 0..1000 {
                let mut out = core::ptr::null_mut();
                // SAFETY: `toctou_ptr` stays live until after `thread::settle(tb)`.
                let st = unsafe {
                    crate::object::exports::ObLogSecurityDescriptor(
                        toctou_ptr.cast(),
                        &raw mut out,
                        1,
                    )
                };
                if st == STATUS_SUCCESS && !out.is_null() {
                    // SAFETY: `out` is an immutable stored descriptor we hold 1 ref to.
                    let slice = unsafe { Entry::descriptor_bytes(out.cast()) };
                    if !crate::lib::security::valid_relative_sd(slice, 0) {
                        bad_stored = true;
                    }
                    // SAFETY: releases the reference acquired above.
                    unsafe {
                        crate::object::exports::ObDereferenceSecurityDescriptor(out, 1);
                    }
                }
            }
        }
        TOCTOU_STOP.store(true, Ordering::Release);
        thread::settle(tb);
        TOCTOU_BUF.store(core::ptr::null_mut(), Ordering::Release);
        drop(toctou_sd);
        made_mut?;
        if bad_stored {
            return Err("ObLogSecurityDescriptor stored a TOCTOU-corrupted descriptor");
        }
        if stored() != entries || pool::usage().blocks != blocks {
            return Err("TOCTOU logging left descriptors in the store");
        }
        Ok(u32::try_from(threads).unwrap_or(u32::MAX) * ROUNDS)
    }

    /// An object carries a descriptor in its header as a binary would find
    /// it; a reader's reference outlives a replacement; the object's going
    /// frees what it carried; and objects with equal descriptors share one
    /// stored copy.
    pub(crate) fn self_test() -> Result<(), &'static str> {
        use nk_ntabi::ob::{OBJECT_BODY, OBJECT_HEADER};
        let first = owned_by(&crate::lib::security::token::LOCAL_SYSTEM)?;
        let second = owned_by(&crate::lib::security::token::ADMINISTRATORS)?;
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
