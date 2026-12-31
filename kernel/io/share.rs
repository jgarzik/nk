//! Share access: the routines a file system keeps its `SHARE_ACCESS`
//! counts with. The rules are `crate::lib::io::share`; this reads and writes
//! the file object's fields and the file system's counts through its pointers.

#![allow(non_snake_case)]

use crate::lib::io::share::{self, Counts, LinkCounts, Open};
use core::marker::PhantomData;
use core::mem::offset_of;
use core::ptr::NonNull;
use nk_ntabi::io::{FILE_OBJECT, LINK_SHARE_ACCESS, SHARE_ACCESS};
use nk_ntabi::status::{NTSTATUS, STATUS_SHARING_VIOLATION, STATUS_SUCCESS};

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

pub(super) fn read(counts: &SharePtr<'_, SHARE_ACCESS>) -> Counts {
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

pub(super) fn write(counts: &mut SharePtr<'_, SHARE_ACCESS>, c: Counts) {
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
pub(super) fn open_of(file: &SharePtr<'_, FILE_OBJECT>) -> Open {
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

/// Record `open` in `file`'s fields (per WDK `IoSetShareAccess` semantics):
/// access bits always, share bits only when access bits are present.
pub(super) fn set_fields(file: &mut SharePtr<'_, FILE_OBJECT>, open: &Open) {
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

pub(super) fn read_link(link: &SharePtr<'_, LINK_SHARE_ACCESS>) -> LinkCounts {
    // SAFETY: `SharePtr` invariant guarantees `link.raw` points to a live `LINK_SHARE_ACCESS`.
    let l = unsafe { link.raw.as_ptr().read_unaligned() };
    LinkCounts {
        open: l.OpenCount,
        deleters: l.Deleters,
        shared_delete: l.SharedDelete,
    }
}

pub(super) fn write_link(link: &mut SharePtr<'_, LINK_SHARE_ACCESS>, l: LinkCounts) {
    // SAFETY: `SharePtr` invariant guarantees `link.raw` points to a live writable `LINK_SHARE_ACCESS`.
    unsafe {
        link.raw.as_ptr().write_unaligned(LINK_SHARE_ACCESS {
            OpenCount: l.open,
            Deleters: l.deleters,
            SharedDelete: l.shared_delete,
        });
    }
}
