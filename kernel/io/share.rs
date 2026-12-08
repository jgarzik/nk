//! Share access: the routines a file system keeps its `SHARE_ACCESS`
//! counts with. The rules are `nk_io::share`; this reads and writes the
//! file object's fields and the file system's counts through its
//! pointers.

#![allow(non_snake_case)]

use core::marker::PhantomData;
use core::mem::offset_of;
use core::ptr::NonNull;
use nk_io::share::{self, Counts, LinkCounts, Open};
use nk_ntabi::io::{FILE_OBJECT, LINK_SHARE_ACCESS, SHARE_ACCESS};
use nk_ntabi::status::{
    NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SHARING_VIOLATION, STATUS_SUCCESS,
};

/// Non-`Copy` raw-pointer view over a live NT share-access ABI struct
/// (`FILE_OBJECT`, `SHARE_ACCESS`, or `LINK_SHARE_ACCESS`).
///
/// # Invariants
/// `raw` points to a live, readable/writable `T` valid for `'a`. All accesses
/// use raw pointer arithmetic (`wrapping_byte_add(offset_of!(...))`) and
/// `read_unaligned` / `write_unaligned`; `&T` and `&mut T` references are never
/// materialized over `raw`.
pub(crate) struct SharePtr<'a, T> {
    raw: NonNull<T>,
    _scope: PhantomData<&'a ()>,
}

impl<'a, T> SharePtr<'a, T> {
    /// Wrap a nullable live pointer to `T`.
    ///
    /// # Safety
    /// `raw` must be null or point to a live, readable/writable `T` valid for
    /// `'a`.
    pub(crate) unsafe fn try_from_raw(raw: *mut T) -> Option<Self> {
        NonNull::new(raw).map(|raw| Self {
            raw,
            _scope: PhantomData,
        })
    }

    /// Wrap an exclusively owned Rust `T` (such as a lock-guarded
    /// `SHARE_ACCESS`).
    pub(crate) fn from_mut(slot: &'a mut T) -> Self {
        Self {
            raw: NonNull::from_mut(slot),
            _scope: PhantomData,
        }
    }
}

fn read(counts: &SharePtr<'_, SHARE_ACCESS>) -> Counts {
    // SAFETY: `SharePtr` invariant guarantees `counts.raw` points to a live `SHARE_ACCESS`.
    let c = unsafe { counts.raw.as_ptr().read_unaligned() };
    Counts {
        open: c.OpenCount,
        readers: c.Readers,
        writers: c.Writers,
        deleters: c.Deleters,
        shared_read: c.SharedRead,
        shared_write: c.SharedWrite,
        shared_delete: c.SharedDelete,
    }
}

fn write(counts: &mut SharePtr<'_, SHARE_ACCESS>, c: Counts) {
    // SAFETY: `SharePtr` invariant guarantees `counts.raw` points to a live writable `SHARE_ACCESS`.
    unsafe {
        counts.raw.as_ptr().write_unaligned(SHARE_ACCESS {
            OpenCount: c.open,
            Readers: c.readers,
            Writers: c.writers,
            Deleters: c.deleters,
            SharedRead: c.shared_read,
            SharedWrite: c.shared_write,
            SharedDelete: c.shared_delete,
        });
    }
}

/// What `file` asked for and shares, from its fields.
fn open_of(file: &SharePtr<'_, FILE_OBJECT>) -> Open {
    let base = file.raw.as_ptr();
    let read_slot = base
        .wrapping_byte_add(offset_of!(FILE_OBJECT, ReadAccess))
        .cast::<u8>();
    // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
    let read = unsafe { read_slot.read_unaligned() } != 0;
    let write_slot = base
        .wrapping_byte_add(offset_of!(FILE_OBJECT, WriteAccess))
        .cast::<u8>();
    // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
    let write = unsafe { write_slot.read_unaligned() } != 0;
    let delete_slot = base
        .wrapping_byte_add(offset_of!(FILE_OBJECT, DeleteAccess))
        .cast::<u8>();
    // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
    let delete = unsafe { delete_slot.read_unaligned() } != 0;
    let shared_read_slot = base
        .wrapping_byte_add(offset_of!(FILE_OBJECT, SharedRead))
        .cast::<u8>();
    // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
    let shared_read = unsafe { shared_read_slot.read_unaligned() } != 0;
    let shared_write_slot = base
        .wrapping_byte_add(offset_of!(FILE_OBJECT, SharedWrite))
        .cast::<u8>();
    // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
    let shared_write = unsafe { shared_write_slot.read_unaligned() } != 0;
    let shared_delete_slot = base
        .wrapping_byte_add(offset_of!(FILE_OBJECT, SharedDelete))
        .cast::<u8>();
    // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
    let shared_delete = unsafe { shared_delete_slot.read_unaligned() } != 0;
    Open {
        read,
        write,
        delete,
        shared_read,
        shared_write,
        shared_delete,
    }
}

/// Record `open` in `file`'s fields: its access always, what it shares
/// only if it has access that counts, as the pinned kernel does.
fn set_fields(file: &mut SharePtr<'_, FILE_OBJECT>, open: &Open) {
    let base = file.raw.as_ptr();
    let read_slot = base
        .wrapping_byte_add(offset_of!(FILE_OBJECT, ReadAccess))
        .cast::<u8>();
    // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
    unsafe { read_slot.write_unaligned(u8::from(open.read)) };
    let write_slot = base
        .wrapping_byte_add(offset_of!(FILE_OBJECT, WriteAccess))
        .cast::<u8>();
    // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
    unsafe { write_slot.write_unaligned(u8::from(open.write)) };
    let delete_slot = base
        .wrapping_byte_add(offset_of!(FILE_OBJECT, DeleteAccess))
        .cast::<u8>();
    // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
    unsafe { delete_slot.write_unaligned(u8::from(open.delete)) };
    if open.counts() {
        let shared_read_slot = base
            .wrapping_byte_add(offset_of!(FILE_OBJECT, SharedRead))
            .cast::<u8>();
        // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
        unsafe { shared_read_slot.write_unaligned(u8::from(open.shared_read)) };
        let shared_write_slot = base
            .wrapping_byte_add(offset_of!(FILE_OBJECT, SharedWrite))
            .cast::<u8>();
        // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
        unsafe { shared_write_slot.write_unaligned(u8::from(open.shared_write)) };
        let shared_delete_slot = base
            .wrapping_byte_add(offset_of!(FILE_OBJECT, SharedDelete))
            .cast::<u8>();
        // SAFETY: `SharePtr` invariant guarantees `base` points to a live `FILE_OBJECT`.
        unsafe { shared_delete_slot.write_unaligned(u8::from(open.shared_delete)) };
    }
}

/// Check `access`/`share_mode` against `counts` and record `file`'s access
/// fields, optionally updating `counts`.
pub(crate) fn check_share_access(
    access: u32,
    share_mode: u32,
    file: &mut SharePtr<'_, FILE_OBJECT>,
    counts: &mut SharePtr<'_, SHARE_ACCESS>,
    update: bool,
) -> NTSTATUS {
    let open = Open::new(access, share_mode);
    set_fields(file, &open);
    if !open.counts() {
        return STATUS_SUCCESS;
    }
    let mut c = read(counts);
    if !share::allowed(&open, &c) {
        return STATUS_SHARING_VIOLATION;
    }
    if update {
        share::add(&open, &mut c);
        write(counts, c);
    }
    STATUS_SUCCESS
}

/// Record the first open of a file into `file` and `counts`.
pub(crate) fn set_share_access(
    access: u32,
    share_mode: u32,
    file: &mut SharePtr<'_, FILE_OBJECT>,
    counts: &mut SharePtr<'_, SHARE_ACCESS>,
) {
    let open = Open::new(access, share_mode);
    let mut c = Counts::default();
    if open.counts() {
        share::add(&open, &mut c);
    }
    set_fields(file, &open);
    write(counts, c);
}

/// Remove `file`'s recorded share access from `counts`.
pub(crate) fn remove_share_access(
    file: &SharePtr<'_, FILE_OBJECT>,
    counts: &mut SharePtr<'_, SHARE_ACCESS>,
) {
    let open = open_of(file);
    if open.counts() {
        let mut c = read(counts);
        share::remove(&open, &mut c);
        write(counts, c);
    }
}

/// [`IoCheckShareAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocheckshareaccess).
///
/// # Safety
/// `file` is a live file object and `counts` a live `SHARE_ACCESS`.
#[deprecated(note = "NT export shim; interior code must call `io::share::check_share_access`")]
pub(crate) unsafe extern "C" fn IoCheckShareAccess(
    access: u32,
    share_mode: u32,
    file: *mut FILE_OBJECT,
    counts: *mut SHARE_ACCESS,
    update: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `file` is a live `FILE_OBJECT`.
    let Some(mut file_view) = (unsafe { SharePtr::try_from_raw(file) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `counts` is a live `SHARE_ACCESS`.
    let Some(mut counts_view) = (unsafe { SharePtr::try_from_raw(counts) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    check_share_access(
        access,
        share_mode,
        &mut file_view,
        &mut counts_view,
        update != 0,
    )
}

/// [`IoSetShareAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetshareaccess):
/// the first open of a file: its counts are this open's alone.
///
/// # Safety
/// As [`IoCheckShareAccess`].
#[deprecated(note = "NT export shim; interior code must call `io::share::set_share_access`")]
pub(crate) unsafe extern "C" fn IoSetShareAccess(
    access: u32,
    share_mode: u32,
    file: *mut FILE_OBJECT,
    counts: *mut SHARE_ACCESS,
) {
    // SAFETY: caller guarantees `file` is a live `FILE_OBJECT`.
    let Some(mut file_view) = (unsafe { SharePtr::try_from_raw(file) }) else {
        return;
    };
    // SAFETY: caller guarantees `counts` is a live `SHARE_ACCESS`.
    let Some(mut counts_view) = (unsafe { SharePtr::try_from_raw(counts) }) else {
        return;
    };
    set_share_access(access, share_mode, &mut file_view, &mut counts_view);
}

/// [`IoUpdateShareAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioupdateshareaccess):
/// count `file`'s open, checked before.
///
/// # Safety
/// As [`IoCheckShareAccess`].
pub(crate) unsafe extern "C" fn IoUpdateShareAccess(
    file: *mut FILE_OBJECT,
    counts: *mut SHARE_ACCESS,
) {
    // SAFETY: caller guarantees `file` is a live `FILE_OBJECT`.
    let Some(file_view) = (unsafe { SharePtr::try_from_raw(file) }) else {
        return;
    };
    let open = open_of(&file_view);
    if open.counts() {
        // SAFETY: caller guarantees `counts` is a live `SHARE_ACCESS`.
        let Some(mut counts_view) = (unsafe { SharePtr::try_from_raw(counts) }) else {
            return;
        };
        let mut c = read(&counts_view);
        share::add(&open, &mut c);
        write(&mut counts_view, c);
    }
}

/// [`IoRemoveShareAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioremoveshareaccess):
/// take `file`'s open out of the counts.
///
/// # Safety
/// As [`IoCheckShareAccess`].
#[deprecated(note = "NT export shim; interior code must call `io::share::remove_share_access`")]
pub(crate) unsafe extern "C" fn IoRemoveShareAccess(
    file: *mut FILE_OBJECT,
    counts: *mut SHARE_ACCESS,
) {
    // SAFETY: caller guarantees `file` is a live `FILE_OBJECT`.
    let Some(file_view) = (unsafe { SharePtr::try_from_raw(file) }) else {
        return;
    };
    // SAFETY: caller guarantees `counts` is a live `SHARE_ACCESS`.
    let Some(mut counts_view) = (unsafe { SharePtr::try_from_raw(counts) }) else {
        return;
    };
    remove_share_access(&file_view, &mut counts_view);
}

fn read_link(link: &SharePtr<'_, LINK_SHARE_ACCESS>) -> LinkCounts {
    // SAFETY: `SharePtr` invariant guarantees `link.raw` points to a live `LINK_SHARE_ACCESS`.
    let l = unsafe { link.raw.as_ptr().read_unaligned() };
    LinkCounts {
        open: l.OpenCount,
        deleters: l.Deleters,
        shared_delete: l.SharedDelete,
    }
}

fn write_link(link: &mut SharePtr<'_, LINK_SHARE_ACCESS>, l: LinkCounts) {
    // SAFETY: `SharePtr` invariant guarantees `link.raw` points to a live writable `LINK_SHARE_ACCESS`.
    unsafe {
        link.raw.as_ptr().write_unaligned(LINK_SHARE_ACCESS {
            OpenCount: l.open,
            Deleters: l.deleters,
            SharedDelete: l.shared_delete,
        });
    }
}

/// [`IoCheckLinkShareAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iochecklinkshareaccess):
/// check share access against both stream `SHARE_ACCESS` and optional per-link
/// `LINK_SHARE_ACCESS`, optionally updating both when `flags` includes
/// `IO_SHARE_ACCESS_UPDATE` (`1`).
///
/// # Safety
/// `file` and `counts` are live; `link_counts` is null or live.
pub(crate) unsafe extern "C" fn IoCheckLinkShareAccess(
    access: u32,
    share_mode: u32,
    file: *mut FILE_OBJECT,
    counts: *mut SHARE_ACCESS,
    link_counts: *mut LINK_SHARE_ACCESS,
    flags: u32,
) -> NTSTATUS {
    let mut open = Open::new(access, share_mode);
    if (flags & share::IO_SHARE_ACCESS_NO_WRITE_PERMISSION) != 0 {
        open.shared_write = true;
    }
    let update_fo = (flags & share::IO_SHARE_ACCESS_DONT_UPDATE_FILE_OBJECT) == 0;
    let force = (flags & share::IO_SHARE_ACCESS_FORCE_CHECK) != 0;
    if update_fo {
        // SAFETY: caller guarantees `file` is null or a live `FILE_OBJECT`.
        if let Some(mut file_view) = unsafe { SharePtr::try_from_raw(file) } {
            set_fields(&mut file_view, &open);
        }
    }
    if !open.counts() && !force {
        return STATUS_SUCCESS;
    }
    // SAFETY: caller guarantees `counts` is null or a live `SHARE_ACCESS`.
    let mut counts_view = unsafe { SharePtr::try_from_raw(counts) };
    let mut c = counts_view.as_ref().map_or_else(Counts::default, read);
    // SAFETY: caller guarantees `link_counts` is null or a live `LINK_SHARE_ACCESS`.
    let mut link_view = unsafe { SharePtr::try_from_raw(link_counts) };
    let mut lc = link_view.as_ref().map(read_link);
    if !share::allowed_link(&open, &c, lc.as_ref(), flags) {
        return STATUS_SHARING_VIOLATION;
    }
    if (flags & share::IO_SHARE_ACCESS_UPDATE) != 0 && open.counts() {
        if let Some(ref mut counts_view) = counts_view {
            share::add(&open, &mut c);
            write(counts_view, c);
        }
        if let (Some(link_view), Some(l)) = (link_view.as_mut(), lc.as_mut()) {
            share::add_link(&open, l, flags);
            write_link(link_view, *l);
        }
    }
    STATUS_SUCCESS
}

/// [`IoSetLinkShareAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetlinkshareaccess):
/// initialize `counts` and optional `link_counts` for the first open.
///
/// # Safety
/// `file` and `counts` are live; `link_counts` is null or live.
pub(crate) unsafe extern "C" fn IoSetLinkShareAccess(
    access: u32,
    share_mode: u32,
    file: *mut FILE_OBJECT,
    counts: *mut SHARE_ACCESS,
    link_counts: *mut LINK_SHARE_ACCESS,
    flags: u32,
) {
    let mut open = Open::new(access, share_mode);
    if (flags & share::IO_SHARE_ACCESS_NO_WRITE_PERMISSION) != 0 {
        open.shared_write = true;
    }
    let mut c = Counts::default();
    let mut l = LinkCounts::default();
    if open.counts() {
        share::add(&open, &mut c);
        share::add_link(&open, &mut l, flags);
    }
    // SAFETY: caller guarantees `file` is null or a live `FILE_OBJECT`.
    if let Some(mut file_view) = unsafe { SharePtr::try_from_raw(file) } {
        set_fields(&mut file_view, &open);
    }
    // SAFETY: caller guarantees `counts` is null or a live `SHARE_ACCESS`.
    if let Some(mut counts_view) = unsafe { SharePtr::try_from_raw(counts) } {
        write(&mut counts_view, c);
    }
    // SAFETY: caller guarantees `link_counts` is null or a live `LINK_SHARE_ACCESS`.
    if let Some(mut link_view) = unsafe { SharePtr::try_from_raw(link_counts) } {
        write_link(&mut link_view, l);
    }
}

/// [`IoUpdateLinkShareAccessEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioupdatelinkshareaccessex):
/// add `file`'s recorded share access to `counts` and optional `link_counts`.
///
/// # Safety
/// `file` is live; `counts` and `link_counts` are null or live.
pub(crate) unsafe extern "C" fn IoUpdateLinkShareAccessEx(
    file: *mut FILE_OBJECT,
    counts: *mut SHARE_ACCESS,
    link_counts: *mut LINK_SHARE_ACCESS,
    flags: u32,
) {
    // SAFETY: caller guarantees `file` is a live `FILE_OBJECT`.
    let Some(file_view) = (unsafe { SharePtr::try_from_raw(file) }) else {
        return;
    };
    let open = open_of(&file_view);
    if open.counts() {
        // SAFETY: caller guarantees `counts` is null or a live `SHARE_ACCESS`.
        if let Some(mut counts_view) = unsafe { SharePtr::try_from_raw(counts) } {
            let mut c = read(&counts_view);
            share::add(&open, &mut c);
            write(&mut counts_view, c);
        }
        // SAFETY: caller guarantees `link_counts` is null or a live `LINK_SHARE_ACCESS`.
        if let Some(mut link_view) = unsafe { SharePtr::try_from_raw(link_counts) } {
            let mut l = read_link(&link_view);
            share::add_link(&open, &mut l, flags);
            write_link(&mut link_view, l);
        }
    }
}

/// [`IoRemoveLinkShareAccessEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioremovelinkshareaccessex):
/// remove `file`'s recorded share access from `counts` and optional `link_counts`.
///
/// # Safety
/// `file` is live; `counts` and `link_counts` are null or live.
pub(crate) unsafe extern "C" fn IoRemoveLinkShareAccessEx(
    file: *mut FILE_OBJECT,
    counts: *mut SHARE_ACCESS,
    link_counts: *mut LINK_SHARE_ACCESS,
    flags: u32,
) {
    // SAFETY: caller guarantees `file` is a live `FILE_OBJECT`.
    let Some(file_view) = (unsafe { SharePtr::try_from_raw(file) }) else {
        return;
    };
    let open = open_of(&file_view);
    if open.counts() {
        // SAFETY: caller guarantees `counts` is null or a live `SHARE_ACCESS`.
        if let Some(mut counts_view) = unsafe { SharePtr::try_from_raw(counts) } {
            let mut c = read(&counts_view);
            share::remove(&open, &mut c);
            write(&mut counts_view, c);
        }
        // SAFETY: caller guarantees `link_counts` is null or a live `LINK_SHARE_ACCESS`.
        if let Some(mut link_view) = unsafe { SharePtr::try_from_raw(link_counts) } {
            let mut l = read_link(&link_view);
            share::remove_link(&open, &mut l, flags);
            write_link(&mut link_view, l);
        }
    }
}
