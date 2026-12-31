//! WDK driver DDI exports extracted from `kernel/io/share.rs`.

#![allow(non_snake_case)]

use super::super::share::*;
use crate::lib::io::share::{self, Counts, LinkCounts, Open};
use nk_ntabi::io::{FILE_OBJECT, LINK_SHARE_ACCESS, SHARE_ACCESS};
use nk_ntabi::status::{
    NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SHARING_VIOLATION, STATUS_SUCCESS,
};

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
