//! IRP extensions: what the I/O manager keeps about a request beside
//! the IRP, and the routines that read and write it. An activity id
//! (`IoSetActivityIdIrp`), four bytes of a driver's own
//! (`IoSetGenericIrpExtension`), and kinds that only Windows' own
//! components make: a file system's tracked offset, a disk I/O
//! attribution handle, an adapter's crypto parameters.
//!
//! The rules are the pinned kernel's (`IopAllocateIrpExtension`,
//! `IopFreeIrpExtension`). The extension is a block of the pool the
//! IRP points to (`IrpExtension`), marked in the IRP's allocation
//! flags and freed with the IRP. A generic extension alone needs no
//! block: its bytes are kept in the pointer's own place, another flag
//! saying so, until a second kind makes a block necessary. NK makes
//! the first two kinds; the others are never there, and the routines
//! that ask for them say so.
//!
//! An IRP is its driver's memory: every field is read and written
//! through raw pointers. Nothing here is locked, as nothing is on
//! Windows: an IRP has one owner at a time.

#![allow(non_snake_case)]

use super::irp::DrvIrp;
use crate::kcore::thread;
use crate::memory::pool;
use core::ffi::c_void;
use nk_ntabi::etw::GUID;
use nk_ntabi::io::*;
use nk_ntabi::status::*;
use nk_ntabi::thread::ACTIVITY_ID;

/// The pool tag of an extension block, Windows' own.
const TAG: u32 = u32::from_le_bytes(*b"IrpX");

/// Whether the IRP's generic extension is kept in `IrpExtension`
/// itself.
fn inline(irp: &DrvIrp<'_>) -> bool {
    irp.allocation_flags() & IRP_ALLOCATION_GENERIC_INLINE != 0
}

/// The IRP's extension block, or null.
fn block(irp: &DrvIrp<'_>) -> *mut IOP_IRP_EXTENSION {
    if inline(irp) {
        core::ptr::null_mut()
    } else {
        irp.irp_extension().cast()
    }
}

/// Whether the IRP has an extension of `kind`
/// (`IopIrpHasExtensionType`).
fn has(irp: &DrvIrp<'_>, kind: u32) -> bool {
    if inline(irp) {
        return kind == IRP_EXTENSION_GENERIC;
    }
    let block = block(irp);
    if block.is_null() {
        return false;
    }
    let types_slot = block
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, TypesAllocated))
        .cast::<u16>();
    // SAFETY: `block` is the IRP's live extension block.
    let types = unsafe { types_slot.read() };
    types & (1 << kind) != 0
}

/// Where an extension of some kind is.
enum Place {
    /// In the IRP's block.
    Block(*mut IOP_IRP_EXTENSION),
    /// A generic extension, in the `IrpExtension` field itself.
    Field,
}

/// Give the IRP an extension of `kind` (`IopAllocateIrpExtension`):
/// mark it in the block the IRP has; or keep a generic extension in
/// the field; or make the block, moving into it the generic extension
/// the field held. `None` without memory.
fn allocate(irp: &DrvIrp<'_>, kind: u32) -> Option<Place> {
    let existing = block(irp);
    if !existing.is_null() {
        let types = existing
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, TypesAllocated))
            .cast::<u16>();
        // SAFETY: `existing` is the IRP's live extension block.
        let prev = unsafe { types.read() };
        // SAFETY: `existing` is the IRP's live extension block, owned by `irp`.
        unsafe { types.write(prev | (1 << kind)) };
        return Some(Place::Block(existing));
    }
    if kind == IRP_EXTENSION_GENERIC {
        irp.or_allocation_flags(IRP_ALLOCATION_GENERIC_INLINE);
        return Some(Place::Field);
    }
    let mut block = pool::PoolBlock::try_alloc_zeroed(size_of::<IOP_IRP_EXTENSION>(), TAG).ok()?;
    let new = block.as_mut_ptr().cast::<IOP_IRP_EXTENSION>();
    let ext_flags = new
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, ExtensionFlags))
        .cast::<u16>();
    // SAFETY: `new` is freshly allocated zeroed memory of `IOP_IRP_EXTENSION` size.
    unsafe { ext_flags.write(1) };
    let mut types = 1u16 << kind;
    if inline(irp) {
        // The generic extension moves from the field to the block.
        let gen_slot = new
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, GenericExtension))
            .cast::<[u8; IRP_GENERIC_EXTENSION_SIZE]>();
        let inline_gen = irp.inline_generic_extension();
        // SAFETY: `new` is freshly allocated zeroed memory of `IOP_IRP_EXTENSION` size.
        unsafe { gen_slot.write(inline_gen) };
        types |= 1 << IRP_EXTENSION_GENERIC;
    }
    let types_slot = new
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, TypesAllocated))
        .cast::<u16>();
    // SAFETY: `new` is freshly allocated zeroed memory of `IOP_IRP_EXTENSION` size.
    unsafe { types_slot.write(types) };
    let new = block.into_raw().cast::<IOP_IRP_EXTENSION>();
    // SAFETY: `new` is a freshly initialized `IOP_IRP_EXTENSION` owned by `irp`.
    unsafe { irp.set_irp_extension(new.cast()) };
    irp.set_allocation_flags(
        (irp.allocation_flags() & !IRP_ALLOCATION_GENERIC_INLINE) | IRP_ALLOCATION_EXTENSION,
    );
    Some(Place::Block(new))
}

/// Take extensions away from the IRP (`IopFreeIrpExtension`): the one
/// of `kind`, or all of them. A generic extension kept in the field
/// goes whatever is asked. The block is freed when it holds nothing
/// more, if `free_block`.
fn release(irp: &DrvIrp<'_>, kind: Option<u32>, free_block: bool) {
    if inline(irp) {
        irp.clear_allocation_flags(IRP_ALLOCATION_GENERIC_INLINE);
        irp.clear_irp_extension();
        return;
    }
    let block = block(irp);
    if block.is_null() {
        return;
    }
    let types = block
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, TypesAllocated))
        .cast::<u16>();
    // SAFETY: `block` is the IRP's live extension block.
    let current = unsafe { types.read() };
    let (left, tracked) = match kind {
        None => (0, current & (1 << IRP_EXTENSION_FS_TRACK_OFFSET) != 0),
        Some(kind) => (
            current & !(1 << kind),
            kind == IRP_EXTENSION_FS_TRACK_OFFSET,
        ),
    };
    if tracked {
        let param0 = block
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, Parameters))
            .cast::<u64>();
        // SAFETY: `block` is the IRP's live extension block.
        unsafe { param0.write(0) };
    }
    // SAFETY: `block` is the IRP's live extension block.
    unsafe { types.write(left) };
    if left == 0 && free_block && irp.allocation_flags() & IRP_ALLOCATION_EXTENSION != 0 {
        // SAFETY: `block` was allocated by `allocate` and is being detached now.
        drop(unsafe { pool::PoolBlock::adopt(block.cast()) });
        irp.clear_allocation_flags(IRP_ALLOCATION_EXTENSION);
        irp.clear_irp_extension();
    }
}

/// An IRP is being freed: its extensions go with it.
pub(crate) fn freed(irp: &DrvIrp<'_>) {
    release(irp, None, true);
}

/// What `IoReuseIrp` carries over the IRP's clearing: the block, and
/// the activity id if the IRP had one.
pub(crate) struct Kept {
    block: *mut IOP_IRP_EXTENSION,
    activity: Option<GUID>,
}

/// Before an IRP is reused: its extensions end, a generic one kept in
/// the field included, but the block stays the IRP's, and so does the
/// activity id, as the pinned kernel's `IoReuseIrp` has it.
pub(crate) fn before_reuse(irp: &DrvIrp<'_>) -> Kept {
    let block = block(irp);
    if block.is_null() {
        return Kept {
            block,
            activity: None,
        };
    }
    let activity = has(irp, IRP_EXTENSION_ACTIVITY_ID).then(|| {
        let slot = block
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, ActivityId))
            .cast::<GUID>();
        // SAFETY: `block` is the IRP's live extension block.
        unsafe { slot.read() }
    });
    let types = block
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, TypesAllocated))
        .cast::<u16>();
    // SAFETY: `block` is the IRP's live extension block.
    unsafe { types.write(0) };
    Kept { block, activity }
}

/// After the IRP has been cleared for reuse, with the allocation flag
/// of its block kept: the block is the IRP's again.
pub(crate) fn after_reuse(irp: &DrvIrp<'_>, kept: Kept) {
    if kept.block.is_null() {
        return;
    }
    // SAFETY: `kept.block` was the IRP's live extension block and was not freed.
    unsafe { irp.set_irp_extension(kept.block.cast()) };
    if let Some(id) = kept.activity {
        let types = kept
            .block
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, TypesAllocated))
            .cast::<u16>();
        // SAFETY: `kept.block` is the IRP's live extension block.
        unsafe { types.write(1 << IRP_EXTENSION_ACTIVITY_ID) };
        let act_slot = kept
            .block
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, ActivityId))
            .cast::<GUID>();
        // SAFETY: `kept.block` is the IRP's live extension block.
        unsafe { act_slot.write(id) };
    }
}

/// Where the running thread keeps the activity id it works under: a
/// pointer in its `ETHREAD`.
fn thread_activity() -> *mut *const GUID {
    thread::with_running_thread(|t| {
        core::ptr::from_ref(t)
            .cast::<u8>()
            .cast_mut()
            .wrapping_add(ACTIVITY_ID)
            .cast()
    })
    .expect("thread_activity before thread init")
}

/// Read the activity id attached to `view`, if any.
fn get_activity_id(view: &DrvIrp<'_>) -> Option<GUID> {
    if !has(view, IRP_EXTENSION_ACTIVITY_ID) {
        return None;
    }
    let slot = block(view)
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, ActivityId))
        .cast::<GUID>();
    // SAFETY: `block(view)` is non-null and live because `has` succeeded.
    Some(unsafe { slot.read() })
}

fn set_activity_id(view: &DrvIrp<'_>, guid: Option<GUID>) -> NTSTATUS {
    let Some(Place::Block(block)) = allocate(view, IRP_EXTENSION_ACTIVITY_ID) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    if let Some(g) = guid {
        let slot = block
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, ActivityId))
            .cast::<GUID>();
        // SAFETY: `block` is live and exclusively allocated/attached to `view`.
        unsafe { slot.write(g) };
        return STATUS_SUCCESS;
    }
    let status = if view.thread().addr() == thread::current_id() {
        nk_tracing::activity::without_teb(nk_tracing::activity::GET_ID)
    } else {
        STATUS_NOT_SUPPORTED
    };
    if !nt_success(status) {
        release(view, Some(IRP_EXTENSION_ACTIVITY_ID), true);
    }
    status
}

/// [`IoGetActivityIdIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetactivityidirp):
/// the activity id the IRP was given; `STATUS_NOT_FOUND` if it has
/// none. NK's I/O manager gives none of its own: Windows gives one to
/// each request while I/O tracing is on, which it never is here
/// ([`IoIsActivityTracingEnabled`]).
///
/// # Safety
/// `irp` is a live IRP; `guid` is writable.
pub(crate) unsafe extern "C" fn IoGetActivityIdIrp(irp: *mut IRP, guid: *mut GUID) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let Some(id) = get_activity_id(&view) else {
        return STATUS_NOT_FOUND;
    };
    // SAFETY: `guid` is writable per the contract.
    unsafe { guid.write_unaligned(id) };
    STATUS_SUCCESS
}

/// [`IoSetActivityIdIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetactivityidirp):
/// give the IRP an activity id. With no id given, Windows takes the
/// calling thread's own (`EtwActivityIdControl`), for the thread the
/// request is of only (`STATUS_NOT_SUPPORTED` for another); NK's
/// threads have no id of their own, so that fails as it does on
/// Windows for a system thread, and the IRP is left without one.
///
/// # Safety
/// `irp` is a live IRP the caller owns; `guid` is null or readable.
pub(crate) unsafe extern "C" fn IoSetActivityIdIrp(irp: *mut IRP, guid: *const GUID) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    // SAFETY: `guid` is null or readable per the contract.
    let id = (!guid.is_null()).then(|| unsafe { guid.read_unaligned() });
    set_activity_id(&view, id)
}

/// [`IoGetActivityIdThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetactivityidthread):
/// the activity id the running thread works under, or null.
pub(crate) extern "C" fn IoGetActivityIdThread() -> *const GUID {
    // SAFETY: the running thread's own field.
    unsafe { thread_activity().read() }
}

/// [`IoClearActivityIdThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioclearactivityidthread):
/// the running thread works under `original_id` again, which is what
/// `IoPropagateActivityIdToThread` handed back.
///
/// # Safety
/// `original_id` is null or a live `GUID` pointer returned by a prior
/// [`IoSetActivityIdThread`] / [`IoPropagateActivityIdToThread`] call.
pub(crate) unsafe extern "C" fn IoClearActivityIdThread(original_id: *const GUID) {
    // SAFETY: the running thread's own field.
    unsafe { thread_activity().write(original_id) };
}

/// [`IoSetActivityIdThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetactivityidthread):
/// associate `activity_id` with the current thread and return the previous one.
///
/// # Safety
/// `activity_id` is null or points to a live `GUID` that remains valid while
/// associated with the current thread.
pub(crate) unsafe extern "C" fn IoSetActivityIdThread(activity_id: *const GUID) -> *const GUID {
    // SAFETY: the running thread's own field.
    unsafe { thread_activity().replace(activity_id) }
}

/// [`IoPropagateActivityIdToThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iopropagateactivityidtothread):
/// the running thread works under the IRP's activity id, copied to
/// `propagated_id`, which the thread then points to; what it pointed
/// to before is handed back for `IoClearActivityIdThread`.
/// `STATUS_NOT_FOUND` if the IRP has no activity id.
///
/// # Safety
/// `irp` is a live IRP; `propagated_id` is writable and stays so until
/// the thread's id is cleared; `original_id` is writable.
pub(crate) unsafe extern "C" fn IoPropagateActivityIdToThread(
    irp: *mut IRP,
    propagated_id: *mut GUID,
    original_id: *mut *const GUID,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let Some(id) = get_activity_id(&view) else {
        return STATUS_NOT_FOUND;
    };
    // SAFETY: caller guarantees `propagated_id` is writable.
    unsafe { propagated_id.write_unaligned(id) };
    let slot = thread_activity();
    // SAFETY: `slot` points to the running thread's `ActivityId` pointer.
    let before = unsafe { slot.read() };
    // SAFETY: `propagated_id` stays valid until the thread's activity id is cleared.
    unsafe { slot.write(propagated_id) };
    // SAFETY: caller guarantees `original_id` is writable.
    unsafe { original_id.write_unaligned(before) };
    STATUS_SUCCESS
}

/// [`IoIsActivityTracingEnabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioisactivitytracingenabled):
/// no. Windows says yes while a trace session listens to the I/O
/// manager's own provider; NK has no session.
pub(crate) extern "C" fn IoIsActivityTracingEnabled() -> u8 {
    0
}

/// Read the 4-byte generic extension attached to `view`, if any.
fn get_generic_extension(view: &DrvIrp<'_>) -> Option<[u8; IRP_GENERIC_EXTENSION_SIZE]> {
    if !has(view, IRP_EXTENSION_GENERIC) {
        return None;
    }
    if inline(view) {
        Some(view.inline_generic_extension())
    } else {
        let slot = block(view)
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, GenericExtension))
            .cast::<[u8; IRP_GENERIC_EXTENSION_SIZE]>();
        // SAFETY: `block(view)` is non-null and live because `has` succeeded.
        Some(unsafe { slot.read() })
    }
}

fn set_generic_extension(view: &DrvIrp<'_>, data: &[u8], overwrite: bool) -> NTSTATUS {
    if data.len() > IRP_GENERIC_EXTENSION_SIZE {
        return STATUS_INVALID_PARAMETER;
    }
    if !overwrite && has(view, IRP_EXTENSION_GENERIC) {
        return STATUS_ALREADY_COMMITTED;
    }
    match allocate(view, IRP_EXTENSION_GENERIC) {
        Some(Place::Field) => {
            let mut cur = view.inline_generic_extension();
            cur[..data.len()].copy_from_slice(data);
            view.set_inline_generic_extension(cur);
        }
        Some(Place::Block(block)) => {
            let to = block
                .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, GenericExtension))
                .cast::<u8>();
            // SAFETY: `block` is live and `data.len() <= IRP_GENERIC_EXTENSION_SIZE`.
            unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), to, data.len()) };
        }
        None => return STATUS_INSUFFICIENT_RESOURCES,
    }
    STATUS_SUCCESS
}

/// [`IoGetGenericIrpExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetgenericirpextension):
/// the first `size` bytes of the IRP's generic extension, which holds
/// four (`STATUS_INVALID_PARAMETER` for more); `STATUS_NOT_FOUND` if
/// the IRP has none.
///
/// # Safety
/// `irp` is a live IRP; `data` is writable for `size` bytes.
pub(crate) unsafe extern "C" fn IoGetGenericIrpExtension(
    irp: *mut IRP,
    data: *mut u8,
    size: u16,
) -> NTSTATUS {
    if usize::from(size) > IRP_GENERIC_EXTENSION_SIZE {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let Some(bytes) = get_generic_extension(&view) else {
        return STATUS_NOT_FOUND;
    };
    // SAFETY: per the contract; `data` is writable for `size` bytes.
    unsafe { core::ptr::copy(bytes.as_ptr(), data, usize::from(size)) };
    STATUS_SUCCESS
}

/// [`IoSetGenericIrpExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetgenericirpextension):
/// write the first `size` bytes of the IRP's generic extension, of at
/// most four (`STATUS_INVALID_PARAMETER`). Unless `overwrite`, an IRP
/// that has one already keeps it (`STATUS_ALREADY_COMMITTED`).
///
/// # Safety
/// `irp` is a live IRP the caller owns; `data` is readable for `size`
/// bytes.
pub(crate) unsafe extern "C" fn IoSetGenericIrpExtension(
    irp: *mut IRP,
    data: *const u8,
    size: u16,
    overwrite: u8,
) -> NTSTATUS {
    let n = usize::from(size);
    if n > IRP_GENERIC_EXTENSION_SIZE {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let mut buf = [0u8; IRP_GENERIC_EXTENSION_SIZE];
    if n > 0 {
        // SAFETY: per the contract; `data` is readable for `n` bytes.
        unsafe { core::ptr::copy_nonoverlapping(data, buf.as_mut_ptr(), n) };
    }
    set_generic_extension(&view, &buf[..n], overwrite != 0)
}

/// The system stops: an IRP has an extension of a kind only Windows'
/// own components make, which NK has none of, and a driver asks for
/// it to be copied.
fn foreign_kind(what: &str) -> ! {
    crate::debug::bugcheck(format_args!(
        "IoPropagateIrpExtension: the source IRP has {what}, which NK never makes and does not \
         copy"
    ))
}

/// [`IoPropagateIrpExtensionEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iopropagateirpextensionex):
/// copy to `target` the extensions of `source` that `flags` name: the
/// activity id, the generic extension, the driver flags. A source
/// with no extension is done at once. `STATUS_INSUFFICIENT_RESOURCES`
/// without memory for the target's block.
///
/// Propagate selected extension fields from `src` to `dst`.
fn propagate_extension(src: &DrvIrp<'_>, dst: &DrvIrp<'_>, flags: u32) -> NTSTATUS {
    if inline(src) {
        if flags & IRP_PROPAGATE_GENERIC != 0 {
            let bytes = get_generic_extension(src).unwrap_or([0u8; IRP_GENERIC_EXTENSION_SIZE]);
            return set_generic_extension(dst, &bytes, true);
        }
        return STATUS_SUCCESS;
    }
    let from = block(src);
    if from.is_null() {
        return STATUS_SUCCESS;
    }
    if flags & IRP_PROPAGATE_ACTIVITY_ID != 0 && has(src, IRP_EXTENSION_ACTIVITY_ID) {
        let slot = from
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, ActivityId))
            .cast::<GUID>();
        // SAFETY: `from` is live because `has` succeeded.
        let id = unsafe { slot.read() };
        let status = set_activity_id(dst, Some(id));
        if !nt_success(status) {
            return status;
        }
    }
    if flags & IRP_PROPAGATE_GENERIC != 0 && has(src, IRP_EXTENSION_GENERIC) {
        let slot = from
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, GenericExtension))
            .cast::<[u8; IRP_GENERIC_EXTENSION_SIZE]>();
        // SAFETY: `from` is live because `has` succeeded.
        let bytes = unsafe { slot.read() };
        let status = set_generic_extension(dst, &bytes, true);
        if !nt_success(status) {
            return status;
        }
    }
    for (flag, kind, what) in [
        (
            IRP_PROPAGATE_FS_TRACK_OFFSET,
            IRP_EXTENSION_FS_TRACK_OFFSET,
            "a file system's tracked offset",
        ),
        (
            IRP_PROPAGATE_DISK_IO_ATTRIBUTION,
            IRP_EXTENSION_DISK_IO_ATTRIBUTION,
            "a disk I/O attribution handle",
        ),
        (
            IRP_PROPAGATE_ADAPTER_CRYPTO,
            IRP_EXTENSION_ADAPTER_CRYPTO,
            "an adapter's crypto parameters",
        ),
    ] {
        if flags & flag != 0 && has(src, kind) {
            foreign_kind(what);
        }
    }
    if flags & IRP_PROPAGATE_DRIVER_FLAGS != 0 && has(src, IRP_EXTENSION_DRIVER_FLAGS) {
        let Some(Place::Block(to)) = allocate(dst, IRP_EXTENSION_DRIVER_FLAGS) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let from_flags = from
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, DriverFlags))
            .cast::<u64>();
        // SAFETY: `from` is a live extension block.
        let drv_flags = unsafe { from_flags.read() };
        let to_flags = to
            .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, DriverFlags))
            .cast::<u64>();
        // SAFETY: `to` is a live extension block allocated for `dst`.
        unsafe { to_flags.write(drv_flags) };
    }
    STATUS_SUCCESS
}

/// Propagate selected IRP extension fields from `source` to `target`.
///
/// # Safety
/// Both are live IRPs; the caller owns `target`.
pub(crate) unsafe extern "C" fn IoPropagateIrpExtensionEx(
    source: *mut IRP,
    target: *mut IRP,
    _tracked_offset: i64,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let src = unsafe { DrvIrp::from_driver(source) };
    // SAFETY: per the contract.
    let dst = unsafe { DrvIrp::from_driver(target) };
    propagate_extension(&src, &dst, flags)
}

/// [`IoPropagateIrpExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iopropagateirpextension):
/// [`IoPropagateIrpExtensionEx`] with no offset.
///
/// # Safety
/// As [`IoPropagateIrpExtensionEx`].
pub(crate) unsafe extern "C" fn IoPropagateIrpExtension(
    source: *mut IRP,
    target: *mut IRP,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let src = unsafe { DrvIrp::from_driver(source) };
    // SAFETY: per the contract.
    let dst = unsafe { DrvIrp::from_driver(target) };
    propagate_extension(&src, &dst, flags)
}

/// [`IoGetIoAttributionHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetioattributionhandle):
/// the handle under which the request's disk I/O is attributed to a
/// process, if the IRP carries one. NK attributes no I/O, so no IRP
/// does: `STATUS_NOT_FOUND`, Windows' answer for such an IRP.
///
/// # Safety
/// `irp` is a live IRP; `handle` is writable.
pub(crate) unsafe extern "C" fn IoGetIoAttributionHandle(
    irp: *mut IRP,
    handle: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if !has(&view, IRP_EXTENSION_DISK_IO_ATTRIBUTION) {
        return STATUS_NOT_FOUND;
    }
    let slot = block(&view)
        .wrapping_byte_add(core::mem::offset_of!(
            IOP_IRP_EXTENSION,
            DiskIoAttributionHandle
        ))
        .cast::<*mut c_void>();
    // SAFETY: `block(&view)` is live because `has` succeeded.
    let attr = unsafe { slot.read() };
    // SAFETY: caller guarantees `handle` is writable.
    unsafe { handle.write_unaligned(attr) };
    STATUS_SUCCESS
}

/// [`IoGetAdapterCryptoEngineExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetadaptercryptoengineextension):
/// the crypto parameters a file system put in the IRP for the
/// adapter's engine. No component of NK puts any:
/// `STATUS_NOT_FOUND`, Windows' answer for such an IRP.
///
/// # Safety
/// `irp` is a live IRP; `parameters` is writable.
pub(crate) unsafe extern "C" fn IoGetAdapterCryptoEngineExtension(
    irp: *mut IRP,
    parameters: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if !has(&view, IRP_EXTENSION_ADAPTER_CRYPTO) {
        return STATUS_NOT_FOUND;
    }
    let params = block(&view)
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, Parameters))
        .cast::<c_void>();
    // SAFETY: caller guarantees `parameters` is writable.
    unsafe { parameters.write_unaligned(params) };
    STATUS_SUCCESS
}

/// [`IoGetFsZeroingOffset`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetfszeroingoffset):
/// the offset from which a file system must zero a read's buffer, if
/// whoever issued the request asked for it (its zeroing-offset
/// extension); else `STATUS_NOT_FOUND`, as on Windows.
///
/// # Safety
/// `irp` is a live IRP; `offset` is writable.
pub(crate) unsafe extern "C" fn IoGetFsZeroingOffset(irp: *mut IRP, offset: *mut u32) -> NTSTATUS {
    // SAFETY: per the contract; the block holds the extension.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if !has(&view, IRP_EXTENSION_FS_ZEROING_OFFSET) {
        return STATUS_NOT_FOUND;
    }
    let slot = block(&view)
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, Parameters))
        .cast::<u32>();
    // SAFETY: `block(&view)` is live because `has` succeeded.
    let val = unsafe { slot.read() };
    // SAFETY: caller guarantees `offset` is writable.
    unsafe { offset.write_unaligned(val) };
    STATUS_SUCCESS
}

/// [`IoSetFsZeroingOffset`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetfszeroingoffset):
/// record the offset in the request's zeroing-offset extension, if it
/// has one; else `STATUS_NOT_FOUND`, as on Windows.
///
/// # Safety
/// `irp` is a live IRP the caller owns.
pub(crate) unsafe extern "C" fn IoSetFsZeroingOffset(irp: *mut IRP, offset: u32) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if !has(&view, IRP_EXTENSION_FS_ZEROING_OFFSET) {
        return STATUS_NOT_FOUND;
    }
    let slot = block(&view)
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, Parameters))
        .cast::<u32>();
    // SAFETY: `block(&view)` is live because `has` succeeded.
    unsafe { slot.write(offset) };
    STATUS_SUCCESS
}

/// [`IoSetFsZeroingOffsetRequired`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetfszeroingoffsetrequired):
/// allocate/mark a zeroing-offset extension on `irp` if not already present.
///
/// # Safety
/// `irp` is a live IRP owned by the caller.
pub(crate) unsafe extern "C" fn IoSetFsZeroingOffsetRequired(irp: *mut IRP) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if has(&view, IRP_EXTENSION_FS_ZEROING_OFFSET) {
        return STATUS_SUCCESS;
    }
    if allocate(&view, IRP_EXTENSION_FS_ZEROING_OFFSET).is_none() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    STATUS_SUCCESS
}

/// `IoSetFsTrackOffsetState`: attach or update the filesystem offset-tracking
/// extension (`IRP_EXTENSION_FS_TRACK_OFFSET`) on `irp`, recording `context`
/// and `callback` in `IOP_IRP_EXTENSION.Parameters[0..2]`.
///
/// # Safety
/// `irp` is a live IRP owned by the caller.
pub(crate) unsafe extern "C" fn IoSetFsTrackOffsetState(
    irp: *mut IRP,
    context: *mut c_void,
    callback: *mut c_void,
) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let Some(Place::Block(ext)) = allocate(&view, IRP_EXTENSION_FS_TRACK_OFFSET) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let param0 = ext
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, Parameters))
        .cast::<u64>();
    // SAFETY: `ext` is a live extension block allocated for `irp`.
    unsafe { param0.write(context.addr() as u64) };
    let param1 = param0.wrapping_add(1);
    // SAFETY: `ext.Parameters` has at least two `u64` elements.
    unsafe { param1.write(callback.addr() as u64) };
    STATUS_SUCCESS
}

/// `IoClearFsTrackOffsetState`: remove the filesystem offset-tracking
/// extension from `irp`, or return `STATUS_NOT_FOUND` if absent.
///
/// # Safety
/// `irp` is a live IRP owned by the caller.
pub(crate) unsafe extern "C" fn IoClearFsTrackOffsetState(irp: *mut IRP) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if !has(&view, IRP_EXTENSION_FS_TRACK_OFFSET) {
        return STATUS_NOT_FOUND;
    }
    release(&view, Some(IRP_EXTENSION_FS_TRACK_OFFSET), false);
    STATUS_SUCCESS
}

/// `IoIrpHasFsTrackOffsetExtensionType`: return `1` if `irp` carries an
/// `IRP_EXTENSION_FS_TRACK_OFFSET` extension, else `0`.
///
/// # Safety
/// `irp` is null or a live IRP.
pub(crate) unsafe extern "C" fn IoIrpHasFsTrackOffsetExtensionType(irp: *const IRP) -> u8 {
    if irp.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `has` only reads `irp`.
    let view = unsafe { DrvIrp::from_driver(irp.cast_mut()) };
    u8::from(has(&view, IRP_EXTENSION_FS_TRACK_OFFSET))
}

/// [`IoTransferActivityId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iotransferactivityid):
/// log an ETW activity-ID transfer event between two activity IDs. When I/O
/// activity tracing is disabled (as on NK), this is a no-op.
pub(crate) extern "C" fn IoTransferActivityId(_dest: *const GUID, _src: *const GUID) {}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// A GUID whose every part is `n`.
    fn id(n: u8) -> GUID {
        GUID {
            Data1: u32::from(n) * 0x0101_0101,
            Data2: u16::from(n) * 0x0101,
            Data3: u16::from(n) * 0x0101,
            Data4: [n; 8],
        }
    }

    /// The activity id of `irp`, or the status of asking.
    fn activity_of(irp: *mut IRP) -> Result<[u8; 16], NTSTATUS> {
        let mut got = id(0xEE);
        // SAFETY: the test's own IRP and a local.
        match unsafe { IoGetActivityIdIrp(irp, &raw mut got) } {
            // SAFETY: a GUID is sixteen plain bytes.
            STATUS_SUCCESS => Ok(unsafe { core::mem::transmute::<GUID, [u8; 16]>(got) }),
            status => Err(status),
        }
    }

    fn bytes(guid: GUID) -> [u8; 16] {
        // SAFETY: a GUID is sixteen plain bytes.
        unsafe { core::mem::transmute::<GUID, [u8; 16]>(guid) }
    }

    /// The generic extension of `irp`, or the status of asking.
    fn generic_of(irp: *mut IRP) -> Result<[u8; 4], NTSTATUS> {
        let mut got = [0xEE; 4];
        // SAFETY: the test's own IRP and a local.
        match unsafe { IoGetGenericIrpExtension(irp, got.as_mut_ptr(), 4) } {
            STATUS_SUCCESS => Ok(got),
            status => Err(status),
        }
    }

    /// Extensions of an IRP: the generic one in the pointer's place and
    /// then in a block, the activity id, what is copied to another IRP,
    /// what survives a reuse, and that the block goes with the IRP.
    /// Returns the facts checked.
    pub(crate) fn extension_test() -> Result<u32, &'static str> {
        use super::super::irp;
        let before = pool::usage().blocks;
        let (first, second) = (irp::alloc(1), irp::alloc(2));
        if first.is_null() || second.is_null() {
            return Err("no memory for two IRPs");
        }
        // SAFETY: `first` is the test's freshly allocated IRP.
        let v1 = unsafe { DrvIrp::from_driver(first) };
        // SAFETY: `second` is the test's freshly allocated IRP.
        let v2 = unsafe { DrvIrp::from_driver(second) };
        let verdict = (|| {
            let set = |irp, data: [u8; 4], size: u16, overwrite: bool| {
                // SAFETY: `irp` is one of the test's live IRPs and `data` is readable for `size` bytes.
                unsafe { IoSetGenericIrpExtension(irp, data.as_ptr(), size, u8::from(overwrite)) }
            };
            let handle = |irp| {
                let mut none = core::ptr::null_mut();
                // SAFETY: `irp` is one of the test's live IRPs and `none` is writable.
                let attr = unsafe { IoGetIoAttributionHandle(irp, &raw mut none) };
                // SAFETY: `irp` is one of the test's live IRPs and `none` is writable.
                let crypto = unsafe { IoGetAdapterCryptoEngineExtension(irp, &raw mut none) };
                (attr, crypto)
            };
            // A new IRP has nothing.
            // SAFETY: `first` and `second` are the test's live IRPs.
            let prop_empty = unsafe { IoPropagateIrpExtension(first, second, 0x3F) };
            if activity_of(first) != Err(STATUS_NOT_FOUND)
                || generic_of(first) != Err(STATUS_NOT_FOUND)
                || handle(first) != (STATUS_NOT_FOUND, STATUS_NOT_FOUND)
                || prop_empty != STATUS_SUCCESS
                || !v2.irp_extension().is_null()
            {
                return Err("an IRP without an extension was found to have one");
            }
            // A generic extension alone lives in the pointer's place.
            if set(first, [1, 2, 3, 4], 5, true) != STATUS_INVALID_PARAMETER
                || set(first, [1, 2, 3, 4], 4, false) != STATUS_SUCCESS
                || v1.allocation_flags() != IRP_ALLOCATION_GENERIC_INLINE
                || v1.irp_extension().addr() != 0x0403_0201
                || pool::usage().blocks != before + 2
            {
                return Err("a generic extension alone was not kept in the IRP itself");
            }
            if set(first, [9, 9, 9, 9], 4, false) != STATUS_ALREADY_COMMITTED
                || set(first, [5, 6, 0, 0], 2, true) != STATUS_SUCCESS
                || generic_of(first) != Ok([5, 6, 3, 4])
                || activity_of(first) != Err(STATUS_NOT_FOUND)
                || handle(first) != (STATUS_NOT_FOUND, STATUS_NOT_FOUND)
            {
                return Err("a generic extension was not kept, overwritten or read back");
            }
            // An activity id needs the block; the generic bytes move.
            let given = id(0x11);
            // SAFETY: `first` is live and `given` is a readable local `GUID`.
            let set_act = unsafe { IoSetActivityIdIrp(first, &raw const given) };
            if set_act != STATUS_SUCCESS
                || v1.allocation_flags() != IRP_ALLOCATION_EXTENSION
                || pool::usage().blocks != before + 3
                || activity_of(first) != Ok(bytes(id(0x11)))
                || generic_of(first) != Ok([5, 6, 3, 4])
            {
                return Err("an activity id did not move the IRP's extensions into a block");
            }
            let block = v1.irp_extension().cast::<IOP_IRP_EXTENSION>();
            // SAFETY: `block` is `first`'s live `IOP_IRP_EXTENSION`.
            let ext_flags = unsafe { (*block).ExtensionFlags };
            // SAFETY: `block` is `first`'s live `IOP_IRP_EXTENSION`.
            let types_alloc = unsafe { (*block).TypesAllocated };
            if (ext_flags, types_alloc) != (1, 0b101) {
                return Err("the extension block does not say what it holds");
            }
            // No id given: the thread's own, which no thread of NK has.
            // SAFETY: `second` is live and null requests the thread's activity id.
            let set_none = unsafe { IoSetActivityIdIrp(second, core::ptr::null()) };
            if set_none != STATUS_NOT_SUPPORTED
                || !v2.irp_extension().is_null()
                || v2.allocation_flags() != 0
                || pool::usage().blocks != before + 3
            {
                return Err("an IRP was given an activity id from a thread that has none");
            }
            // Copied: what the flags name, and no more.
            // SAFETY: `first` and `second` are the test's live IRPs.
            let prop_gen = unsafe { IoPropagateIrpExtension(first, second, IRP_PROPAGATE_GENERIC) };
            if prop_gen != STATUS_SUCCESS
                || generic_of(second) != Ok([5, 6, 3, 4])
                || activity_of(second) != Err(STATUS_NOT_FOUND)
                || v2.allocation_flags() != IRP_ALLOCATION_GENERIC_INLINE
            {
                return Err("the generic extension alone was not copied to another IRP");
            }
            // SAFETY: `first` and `second` are the test's live IRPs.
            let prop_ex = unsafe { IoPropagateIrpExtensionEx(first, second, 0x1000, 0x3E) };
            if prop_ex != STATUS_SUCCESS
                || activity_of(second) != Ok(bytes(id(0x11)))
                || generic_of(second) != Ok([5, 6, 3, 4])
            {
                return Err("the activity id was not copied to another IRP");
            }
            // From an IRP whose generic extension is in the field.
            release(&v2, None, true);
            if set(second, [7, 7, 7, 7], 4, true) != STATUS_SUCCESS
                || set(first, [0, 0, 0, 0], 4, true) != STATUS_SUCCESS
            {
                return Err("a generic extension kept in an IRP was not copied as asked");
            }
            // SAFETY: `second` and `first` are the test's live IRPs.
            let prop_act =
                unsafe { IoPropagateIrpExtension(second, first, IRP_PROPAGATE_ACTIVITY_ID) };
            if prop_act != STATUS_SUCCESS || generic_of(first) != Ok([0, 0, 0, 0]) {
                return Err("a generic extension kept in an IRP was not copied as asked");
            }
            // SAFETY: `second` and `first` are the test's live IRPs.
            let prop_all = unsafe { IoPropagateIrpExtension(second, first, 0x3F) };
            if prop_all != STATUS_SUCCESS || generic_of(first) != Ok([7, 7, 7, 7]) {
                return Err("a generic extension kept in an IRP was not copied as asked");
            }
            // Reused: the block and the activity id stay, the rest goes.
            // SAFETY: `first` is owned by this test and ready for reuse.
            unsafe { irp::IoReuseIrp(first, STATUS_SUCCESS) };
            // SAFETY: `second` is owned by this test and ready for reuse.
            unsafe { irp::IoReuseIrp(second, STATUS_SUCCESS) };
            if v1.irp_extension().cast() != block
                || v1.allocation_flags() != IRP_ALLOCATION_EXTENSION
                || activity_of(first) != Ok(bytes(id(0x11)))
                || generic_of(first) != Err(STATUS_NOT_FOUND)
                || v2.allocation_flags() != 0
                || !v2.irp_extension().is_null()
                || generic_of(second) != Err(STATUS_NOT_FOUND)
            {
                return Err("a reused IRP did not keep its block and activity id alone");
            }
            Ok(27)
        })();
        // SAFETY: `first` is the test's IRP and no driver holds it.
        unsafe { irp::free(first) };
        // SAFETY: `second` is the test's IRP and no driver holds it.
        unsafe { irp::free(second) };
        let facts = verdict?;
        if pool::usage().blocks != before {
            return Err("an IRP's extension block was not freed with the IRP");
        }
        Ok(facts)
    }

    /// The activity id a thread works under: taken from an IRP and given
    /// back.
    pub(crate) fn thread_activity_test() -> Result<(), &'static str> {
        use super::super::irp;
        if IoIsActivityTracingEnabled() != 0 {
            return Err("I/O tracing was reported as on");
        }
        let request = irp::alloc(1);
        if request.is_null() {
            return Err("no memory for an IRP");
        }
        let at_first = IoGetActivityIdThread();
        let mut propagated = id(0);
        let mut original = core::ptr::without_provenance::<GUID>(0x5A5A);
        let verdict = (|| {
            // SAFETY: `request` is the test's live IRP; `propagated` and `original` are writable locals.
            let prop_none = unsafe {
                IoPropagateActivityIdToThread(request, &raw mut propagated, &raw mut original)
            };
            if prop_none != STATUS_NOT_FOUND
                || original.addr() != 0x5A5A
                || IoGetActivityIdThread() != at_first
            {
                return Err("an IRP without an activity id gave a thread one");
            }
            let given = id(0x22);
            // SAFETY: `request` is live and `given` is a readable local `GUID`.
            let set_st = unsafe { IoSetActivityIdIrp(request, &raw const given) };
            // SAFETY: `request` is live; `propagated` outlives the thread's use and `original` is writable.
            let prop_st = unsafe {
                IoPropagateActivityIdToThread(request, &raw mut propagated, &raw mut original)
            };
            // SAFETY: `propagated` is a live local `GUID`.
            let propagated_val = unsafe { (&raw const propagated).read() };
            if set_st != STATUS_SUCCESS
                || prop_st != STATUS_SUCCESS
                || bytes(propagated_val) != bytes(id(0x22))
                || IoGetActivityIdThread() != &raw const propagated
                || original != at_first
            {
                return Err("a thread was not given the IRP's activity id");
            }
            // SAFETY: `original` is the thread's saved activity-id pointer.
            unsafe { IoClearActivityIdThread(original) };
            if IoGetActivityIdThread() != at_first {
                return Err("a thread's activity id was not given back");
            }
            Ok(())
        })();
        // SAFETY: `at_first` is the thread's original activity-id pointer.
        unsafe { IoClearActivityIdThread(at_first) };
        // SAFETY: the test's IRP, which no driver holds.
        unsafe { irp::free(request) };
        verdict
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;

/// The bit of an IRP's driver flags (`IRP_EXTENSION_DRIVER_FLAGS`) that
/// says a paging read is not the kernel's.
const DRIVER_FLAG_NOT_KERNEL_PAGING_READ: u64 = 1 << 32;

/// `IoIsKernelPagingRead` (not exported; slot 7 of the I/O rate control
/// host's interface, which `iorate.sys` calls): whether `irp` counts as
/// the kernel's own paging read. As the pinned kernel answers: yes,
/// unless the IRP carries driver flags with bit 32 set.
///
/// # Safety
/// `irp` is a live IRP.
pub(crate) unsafe extern "C" fn IoIsKernelPagingRead(irp: *mut IRP) -> u8 {
    // SAFETY: per the contract.
    let irp = unsafe { DrvIrp::from_driver(irp) };
    if !has(&irp, IRP_EXTENSION_DRIVER_FLAGS) {
        return 1;
    }
    let flags = block(&irp)
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, DriverFlags))
        .cast::<u64>();
    // SAFETY: `has` found the IRP's live extension block.
    u8::from(unsafe { flags.read() } & DRIVER_FLAG_NOT_KERNEL_PAGING_READ == 0)
}
