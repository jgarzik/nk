//! IRP extensions: what the I/O manager keeps about a request beside
//! the IRP, and the routines that read and write it. An activity id
//! (`IoSetActivityIdIrp`), four bytes of a driver's own
//! (`IoSetGenericIrpExtension`), and kinds that only Windows' own
//! components make: a file system's tracked offset, a disk I/O
//! attribution handle, an adapter's crypto parameters.
//!
//! Lifecycle rules follow WDK `IoSetActivityIdIrp` / `IoCopyCurrentIrpStackLocationToNext`
//! and driver-observed `IOP_IRP_EXTENSION` behavior (`doc/BUGS.md`). The
//! extension is a block of pool that `IRP.IrpExtension` points to, marked in
//! the IRP's allocation flags and freed with the IRP. A generic extension
//! alone needs no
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
pub(super) use crate::kcore::thread;
pub(super) use crate::memory::pool;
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
pub(super) fn block(irp: &DrvIrp<'_>) -> *mut IOP_IRP_EXTENSION {
    if inline(irp) {
        core::ptr::null_mut()
    } else {
        irp.irp_extension().cast()
    }
}

/// Whether the IRP has an extension of `kind`
/// (`IopIrpHasExtensionType`).
pub(super) fn has(irp: &DrvIrp<'_>, kind: u32) -> bool {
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
pub(super) enum Place {
    /// In the IRP's block.
    Block(*mut IOP_IRP_EXTENSION),
    /// A generic extension, in the `IrpExtension` field itself.
    Field,
}

/// Give the IRP an extension of `kind` (`IopAllocateIrpExtension`):
/// mark it in the block the IRP has; or keep a generic extension in
/// the field; or make the block, moving into it the generic extension
/// the field held. `None` without memory.
pub(super) fn allocate(irp: &DrvIrp<'_>, kind: u32) -> Option<Place> {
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
pub(super) fn release(irp: &DrvIrp<'_>, kind: Option<u32>, free_block: bool) {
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

/// Before an IRP is reused (`IoReuseIrp`): its extensions end, a generic one
/// kept in the field included, while the extension block and activity ID stay
/// attached to the IRP (driver-observed; see `doc/BUGS.md`).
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
pub(super) fn thread_activity() -> *mut *const GUID {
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
pub(super) fn get_activity_id(view: &DrvIrp<'_>) -> Option<GUID> {
    if !has(view, IRP_EXTENSION_ACTIVITY_ID) {
        return None;
    }
    let slot = block(view)
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, ActivityId))
        .cast::<GUID>();
    // SAFETY: `block(view)` is non-null and live because `has` succeeded.
    Some(unsafe { slot.read() })
}

pub(super) fn set_activity_id(view: &DrvIrp<'_>, guid: Option<GUID>) -> NTSTATUS {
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
        crate::lib::tracing::activity::without_teb(crate::lib::tracing::activity::GET_ID)
    } else {
        STATUS_NOT_SUPPORTED
    };
    if !nt_success(status) {
        release(view, Some(IRP_EXTENSION_ACTIVITY_ID), true);
    }
    status
}

/// Read the 4-byte generic extension attached to `view`, if any.
pub(super) fn get_generic_extension(view: &DrvIrp<'_>) -> Option<[u8; IRP_GENERIC_EXTENSION_SIZE]> {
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

pub(super) fn set_generic_extension(view: &DrvIrp<'_>, data: &[u8], overwrite: bool) -> NTSTATUS {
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
pub(super) fn propagate_extension(src: &DrvIrp<'_>, dst: &DrvIrp<'_>, flags: u32) -> NTSTATUS {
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
        match unsafe { crate::io::exports::IoGetActivityIdIrp(irp, &raw mut got) } {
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
        match unsafe { crate::io::exports::IoGetGenericIrpExtension(irp, got.as_mut_ptr(), 4) } {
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
        let before = pool::usage_excluding_workers().blocks;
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
                unsafe {
                    crate::io::exports::IoSetGenericIrpExtension(
                        irp,
                        data.as_ptr(),
                        size,
                        u8::from(overwrite),
                    )
                }
            };
            let handle = |irp| {
                let mut none = core::ptr::null_mut();
                // SAFETY: `irp` is one of the test's live IRPs and `none` is writable.
                let attr =
                    unsafe { crate::io::exports::IoGetIoAttributionHandle(irp, &raw mut none) };
                // SAFETY: `irp` is one of the test's live IRPs and `none` is writable.
                let crypto = unsafe {
                    crate::io::exports::IoGetAdapterCryptoEngineExtension(irp, &raw mut none)
                };
                (attr, crypto)
            };
            // A new IRP has nothing.
            // SAFETY: `first` and `second` are the test's live IRPs.
            let prop_empty =
                unsafe { crate::io::exports::IoPropagateIrpExtension(first, second, 0x3F) };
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
                || pool::usage_excluding_workers().blocks != before + 2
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
            let set_act =
                unsafe { crate::io::exports::IoSetActivityIdIrp(first, &raw const given) };
            if set_act != STATUS_SUCCESS
                || v1.allocation_flags() != IRP_ALLOCATION_EXTENSION
                || pool::usage_excluding_workers().blocks != before + 3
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
            let set_none =
                unsafe { crate::io::exports::IoSetActivityIdIrp(second, core::ptr::null()) };
            if set_none != STATUS_NOT_SUPPORTED
                || !v2.irp_extension().is_null()
                || v2.allocation_flags() != 0
                || pool::usage_excluding_workers().blocks != before + 3
            {
                return Err("an IRP was given an activity id from a thread that has none");
            }
            // Copied: what the flags name, and no more.
            // SAFETY: `first` and `second` are the test's live IRPs.
            let prop_gen = unsafe {
                crate::io::exports::IoPropagateIrpExtension(first, second, IRP_PROPAGATE_GENERIC)
            };
            if prop_gen != STATUS_SUCCESS
                || generic_of(second) != Ok([5, 6, 3, 4])
                || activity_of(second) != Err(STATUS_NOT_FOUND)
                || v2.allocation_flags() != IRP_ALLOCATION_GENERIC_INLINE
            {
                return Err("the generic extension alone was not copied to another IRP");
            }
            // SAFETY: `first` and `second` are the test's live IRPs.
            let prop_ex = unsafe {
                crate::io::exports::IoPropagateIrpExtensionEx(first, second, 0x1000, 0x3E)
            };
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
            let prop_act = unsafe {
                crate::io::exports::IoPropagateIrpExtension(
                    second,
                    first,
                    IRP_PROPAGATE_ACTIVITY_ID,
                )
            };
            if prop_act != STATUS_SUCCESS || generic_of(first) != Ok([0, 0, 0, 0]) {
                return Err("a generic extension kept in an IRP was not copied as asked");
            }
            // SAFETY: `second` and `first` are the test's live IRPs.
            let prop_all =
                unsafe { crate::io::exports::IoPropagateIrpExtension(second, first, 0x3F) };
            if prop_all != STATUS_SUCCESS || generic_of(first) != Ok([7, 7, 7, 7]) {
                return Err("a generic extension kept in an IRP was not copied as asked");
            }
            // Reused: the block and the activity id stay, the rest goes.
            // SAFETY: `first` is owned by this test and ready for reuse.
            unsafe { crate::io::exports::IoReuseIrp(first, STATUS_SUCCESS) };
            // SAFETY: `second` is owned by this test and ready for reuse.
            unsafe { crate::io::exports::IoReuseIrp(second, STATUS_SUCCESS) };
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
        if pool::usage_excluding_workers().blocks != before {
            return Err("an IRP's extension block was not freed with the IRP");
        }
        Ok(facts)
    }

    /// The activity id a thread works under: taken from an IRP and given
    /// back.
    pub(crate) fn thread_activity_test() -> Result<(), &'static str> {
        use super::super::irp;
        if crate::io::exports::IoIsActivityTracingEnabled() != 0 {
            return Err("I/O tracing was reported as on");
        }
        let request = irp::alloc(1);
        if request.is_null() {
            return Err("no memory for an IRP");
        }
        let at_first = crate::io::exports::IoGetActivityIdThread();
        let mut propagated = id(0);
        let mut original = core::ptr::without_provenance::<GUID>(0x5A5A);
        let verdict = (|| {
            // SAFETY: `request` is the test's live IRP; `propagated` and `original` are writable locals.
            let prop_none = unsafe {
                crate::io::exports::IoPropagateActivityIdToThread(
                    request,
                    &raw mut propagated,
                    &raw mut original,
                )
            };
            if prop_none != STATUS_NOT_FOUND
                || original.addr() != 0x5A5A
                || crate::io::exports::IoGetActivityIdThread() != at_first
            {
                return Err("an IRP without an activity id gave a thread one");
            }
            let given = id(0x22);
            // SAFETY: `request` is live and `given` is a readable local `GUID`.
            let set_st =
                unsafe { crate::io::exports::IoSetActivityIdIrp(request, &raw const given) };
            // SAFETY: `request` is live; `propagated` outlives the thread's use and `original` is writable.
            let prop_st = unsafe {
                crate::io::exports::IoPropagateActivityIdToThread(
                    request,
                    &raw mut propagated,
                    &raw mut original,
                )
            };
            // SAFETY: `propagated` is a live local `GUID`.
            let propagated_val = unsafe { (&raw const propagated).read() };
            if set_st != STATUS_SUCCESS
                || prop_st != STATUS_SUCCESS
                || bytes(propagated_val) != bytes(id(0x22))
                || crate::io::exports::IoGetActivityIdThread() != &raw const propagated
                || original != at_first
            {
                return Err("a thread was not given the IRP's activity id");
            }
            // SAFETY: `original` is the thread's saved activity-id pointer.
            unsafe { crate::io::exports::IoClearActivityIdThread(original) };
            if crate::io::exports::IoGetActivityIdThread() != at_first {
                return Err("a thread's activity id was not given back");
            }
            Ok(())
        })();
        // SAFETY: `at_first` is the thread's original activity-id pointer.
        unsafe { crate::io::exports::IoClearActivityIdThread(at_first) };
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
/// host's interface, called by `iorate.sys`; undocumented kernel-only
/// contract, `doc/BUGS.md`): whether `irp` counts as the kernel's own
/// paging read (true unless the IRP carries driver flags with bit 32 set).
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
