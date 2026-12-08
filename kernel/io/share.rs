//! Share access: the routines a file system keeps its `SHARE_ACCESS`
//! counts with. The rules are `nk_io::share`; this reads and writes the
//! file object's fields and the file system's counts through its
//! pointers.

#![allow(non_snake_case)]

use nk_io::share::{self, Counts, LinkCounts, Open};
use nk_ntabi::io::{FILE_OBJECT, LINK_SHARE_ACCESS, SHARE_ACCESS};
use nk_ntabi::status::{NTSTATUS, STATUS_SHARING_VIOLATION, STATUS_SUCCESS};

fn read(c: &SHARE_ACCESS) -> Counts {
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

fn write(counts: &mut SHARE_ACCESS, c: Counts) {
    *counts = SHARE_ACCESS {
        OpenCount: c.open,
        Readers: c.readers,
        Writers: c.writers,
        Deleters: c.deleters,
        SharedRead: c.shared_read,
        SharedWrite: c.shared_write,
        SharedDelete: c.shared_delete,
    };
}

/// What `file` asked for and shares, from its fields.
fn open_of(file: &FILE_OBJECT) -> Open {
    Open {
        read: file.ReadAccess != 0,
        write: file.WriteAccess != 0,
        delete: file.DeleteAccess != 0,
        shared_read: file.SharedRead != 0,
        shared_write: file.SharedWrite != 0,
        shared_delete: file.SharedDelete != 0,
    }
}

/// Record `open` in `file`'s fields: its access always, what it shares
/// only if it has access that counts, as the pinned kernel does.
fn set_fields(file: &mut FILE_OBJECT, open: &Open) {
    file.ReadAccess = u8::from(open.read);
    file.WriteAccess = u8::from(open.write);
    file.DeleteAccess = u8::from(open.delete);
    if open.counts() {
        file.SharedRead = u8::from(open.shared_read);
        file.SharedWrite = u8::from(open.shared_write);
        file.SharedDelete = u8::from(open.shared_delete);
    }
}

/// Check `access`/`share_mode` against `counts` and record `file`'s access
/// fields, optionally updating `counts`.
pub(crate) fn check_share_access(
    access: u32,
    share_mode: u32,
    file: &mut FILE_OBJECT,
    counts: &mut SHARE_ACCESS,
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
    file: &mut FILE_OBJECT,
    counts: &mut SHARE_ACCESS,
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
pub(crate) fn remove_share_access(file: &FILE_OBJECT, counts: &mut SHARE_ACCESS) {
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
    // SAFETY: per the contract.
    check_share_access(
        access,
        share_mode,
        unsafe { &mut *file },
        unsafe { &mut *counts },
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
    // SAFETY: per the contract.
    set_share_access(access, share_mode, unsafe { &mut *file }, unsafe {
        &mut *counts
    });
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
    // SAFETY: per the contract.
    let open = open_of(unsafe { &*file });
    if open.counts() {
        // SAFETY: per the contract.
        let counts_ref = unsafe { &mut *counts };
        let mut c = read(counts_ref);
        share::add(&open, &mut c);
        write(counts_ref, c);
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
    // SAFETY: per the contract.
    remove_share_access(unsafe { &*file }, unsafe { &mut *counts });
}

fn read_link(l: &LINK_SHARE_ACCESS) -> LinkCounts {
    LinkCounts {
        open: l.OpenCount,
        deleters: l.Deleters,
        shared_delete: l.SharedDelete,
    }
}

fn write_link(link: &mut LINK_SHARE_ACCESS, l: LinkCounts) {
    *link = LINK_SHARE_ACCESS {
        OpenCount: l.open,
        Deleters: l.deleters,
        SharedDelete: l.shared_delete,
    };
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
    if !file.is_null() && update_fo {
        // SAFETY: per the contract.
        set_fields(unsafe { &mut *file }, &open);
    }
    if !open.counts() && !force {
        return STATUS_SUCCESS;
    }
    let mut c = if counts.is_null() {
        Counts::default()
    } else {
        // SAFETY: per the contract.
        read(unsafe { &*counts })
    };
    let mut lc = if link_counts.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        Some(read_link(unsafe { &*link_counts }))
    };
    if !share::allowed_link(&open, &c, lc.as_ref(), flags) {
        return STATUS_SHARING_VIOLATION;
    }
    if (flags & share::IO_SHARE_ACCESS_UPDATE) != 0 && open.counts() {
        if !counts.is_null() {
            share::add(&open, &mut c);
            // SAFETY: per the contract.
            write(unsafe { &mut *counts }, c);
        }
        if let Some(ref mut l) = lc {
            share::add_link(&open, l, flags);
            // SAFETY: per the contract.
            write_link(unsafe { &mut *link_counts }, *l);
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
    if !file.is_null() {
        // SAFETY: per the contract.
        set_fields(unsafe { &mut *file }, &open);
    }
    if !counts.is_null() {
        // SAFETY: per the contract.
        write(unsafe { &mut *counts }, c);
    }
    if !link_counts.is_null() {
        // SAFETY: per the contract.
        write_link(unsafe { &mut *link_counts }, l);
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
    // SAFETY: per the contract.
    let open = open_of(unsafe { &*file });
    if open.counts() {
        if !counts.is_null() {
            // SAFETY: per the contract.
            let counts_ref = unsafe { &mut *counts };
            let mut c = read(counts_ref);
            share::add(&open, &mut c);
            write(counts_ref, c);
        }
        if !link_counts.is_null() {
            // SAFETY: per the contract.
            let link_ref = unsafe { &mut *link_counts };
            let mut l = read_link(link_ref);
            share::add_link(&open, &mut l, flags);
            write_link(link_ref, l);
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
    // SAFETY: per the contract.
    let open = open_of(unsafe { &*file });
    if open.counts() {
        if !counts.is_null() {
            // SAFETY: per the contract.
            let counts_ref = unsafe { &mut *counts };
            let mut c = read(counts_ref);
            share::remove(&open, &mut c);
            write(counts_ref, c);
        }
        if !link_counts.is_null() {
            // SAFETY: per the contract.
            let link_ref = unsafe { &mut *link_counts };
            let mut l = read_link(link_ref);
            share::remove_link(&open, &mut l, flags);
            write_link(link_ref, l);
        }
    }
}
