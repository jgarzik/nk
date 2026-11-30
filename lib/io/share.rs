//! Share access, as the pinned kernel's `IoCheckLinkShareAccess` keeps
//! it for `IoCheckShareAccess`, `IoSetShareAccess`,
//! `IoUpdateShareAccess` and `IoRemoveShareAccess`: what an open asks
//! for and lets others have, against the counts of the opens before it
//! ([`IoCheckShareAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocheckshareaccess)).

/// The counts a file system keeps per file (`SHARE_ACCESS`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub open: u32,
    pub readers: u32,
    pub writers: u32,
    pub deleters: u32,
    pub shared_read: u32,
    pub shared_write: u32,
    pub shared_delete: u32,
}

/// What one open asks for and shares: the `FILE_OBJECT` fields
/// `ReadAccess` .. `SharedDelete`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Open {
    pub read: bool,
    pub write: bool,
    pub delete: bool,
    pub shared_read: bool,
    pub shared_write: bool,
    pub shared_delete: bool,
}

impl Open {
    /// From an open's granted access and share mode.
    pub fn new(access: u32, share: u32) -> Self {
        Self {
            // FILE_READ_DATA | FILE_EXECUTE
            read: access & 0x21 != 0,
            // FILE_WRITE_DATA | FILE_APPEND_DATA
            write: access & 0x6 != 0,
            // DELETE
            delete: access & 0x1_0000 != 0,
            shared_read: share & 1 != 0,
            shared_write: share & 2 != 0,
            shared_delete: share & 4 != 0,
        }
    }

    /// Whether the open has access that counts: an open for attributes
    /// alone neither conflicts nor is counted.
    pub fn counts(&self) -> bool {
        self.read || self.write || self.delete
    }
}

/// Whether `open` may join the opens counted in `counts`.
pub fn allowed(open: &Open, counts: &Counts) -> bool {
    !((open.read && counts.shared_read < counts.open)
        || (open.write && counts.shared_write < counts.open)
        || (open.delete && counts.shared_delete < counts.open)
        || (counts.readers != 0 && !open.shared_read)
        || (counts.writers != 0 && !open.shared_write)
        || (counts.deleters != 0 && !open.shared_delete))
}

/// Count `open` in `counts`.
pub fn add(open: &Open, counts: &mut Counts) {
    counts.open += 1;
    counts.readers += u32::from(open.read);
    counts.writers += u32::from(open.write);
    counts.deleters += u32::from(open.delete);
    counts.shared_read += u32::from(open.shared_read);
    counts.shared_write += u32::from(open.shared_write);
    counts.shared_delete += u32::from(open.shared_delete);
}

/// Take `open` out of `counts`.
pub fn remove(open: &Open, counts: &mut Counts) {
    counts.open = counts.open.wrapping_sub(1);
    counts.readers = counts.readers.wrapping_sub(u32::from(open.read));
    counts.writers = counts.writers.wrapping_sub(u32::from(open.write));
    counts.deleters = counts.deleters.wrapping_sub(u32::from(open.delete));
    counts.shared_read = counts.shared_read.wrapping_sub(u32::from(open.shared_read));
    counts.shared_write = counts
        .shared_write
        .wrapping_sub(u32::from(open.shared_write));
    counts.shared_delete = counts
        .shared_delete
        .wrapping_sub(u32::from(open.shared_delete));
}

/// Per-link delete-sharing counts (`LINK_SHARE_ACCESS`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkCounts {
    pub open: u32,
    pub deleters: u32,
    pub shared_delete: u32,
}

/// Flags for `IoCheckLinkShareAccess` / `IoSetLinkShareAccess` /
/// `IoUpdateLinkShareAccessEx` / `IoRemoveLinkShareAccessEx`.
pub const IO_SHARE_ACCESS_UPDATE: u32 = 0x0000_0001;
pub const IO_SHARE_ACCESS_DONT_UPDATE_FILE_OBJECT: u32 = 0x0000_0002;
pub const IO_SHARE_ACCESS_DONT_CHECK_READ: u32 = 0x0000_0004;
pub const IO_SHARE_ACCESS_DONT_CHECK_WRITE: u32 = 0x0000_0008;
pub const IO_SHARE_ACCESS_DONT_CHECK_DELETE: u32 = 0x0000_0010;
pub const IO_SHARE_ACCESS_FORCE_CHECK: u32 = 0x0000_0020;
pub const IO_SHARE_ACCESS_NON_PRIMARY_STREAM: u32 = 0x0000_0080;
pub const IO_SHARE_ACCESS_NO_WRITE_PERMISSION: u32 = 0x8000_0000;

/// Check whether `open` is allowed against stream `counts` and optional
/// per-link `link_counts` under `flags`.
pub fn allowed_link(
    open: &Open,
    counts: &Counts,
    link_counts: Option<&LinkCounts>,
    flags: u32,
) -> bool {
    let check_read = (flags & IO_SHARE_ACCESS_DONT_CHECK_READ) == 0;
    let check_write = (flags & IO_SHARE_ACCESS_DONT_CHECK_WRITE) == 0;
    let check_delete = (flags & IO_SHARE_ACCESS_DONT_CHECK_DELETE) == 0;
    let non_primary = (flags & IO_SHARE_ACCESS_NON_PRIMARY_STREAM) != 0;

    if check_read
        && ((open.read && counts.shared_read < counts.open)
            || (counts.readers != 0 && !open.shared_read))
    {
        return false;
    }
    if check_write
        && ((open.write && counts.shared_write < counts.open)
            || (counts.writers != 0 && !open.shared_write))
    {
        return false;
    }
    if check_delete {
        if let Some(lc) = link_counts {
            let delete_req = open.delete && !non_primary;
            if (delete_req && lc.shared_delete < lc.open)
                || (lc.deleters != 0 && !open.shared_delete)
            {
                return false;
            }
        } else if (open.delete && counts.shared_delete < counts.open)
            || (counts.deleters != 0 && !open.shared_delete)
        {
            return false;
        }
    }
    true
}

/// Add `open` to `link_counts` under `flags`.
pub fn add_link(open: &Open, link_counts: &mut LinkCounts, flags: u32) {
    link_counts.open += 1;
    if (flags & IO_SHARE_ACCESS_NON_PRIMARY_STREAM) == 0 {
        link_counts.deleters += u32::from(open.delete);
    }
    link_counts.shared_delete += u32::from(open.shared_delete);
}

/// Remove `open` from `link_counts` under `flags`.
pub fn remove_link(open: &Open, link_counts: &mut LinkCounts, flags: u32) {
    link_counts.open = link_counts.open.wrapping_sub(1);
    if (flags & IO_SHARE_ACCESS_NON_PRIMARY_STREAM) == 0 {
        link_counts.deleters = link_counts.deleters.wrapping_sub(u32::from(open.delete));
    }
    link_counts.shared_delete = link_counts
        .shared_delete
        .wrapping_sub(u32::from(open.shared_delete));
}

#[cfg(test)]
mod tests {
    use super::*;

    const READ: u32 = 0x1;
    const WRITE: u32 = 0x2;
    const DELETE: u32 = 0x1_0000;

    fn counted(opens: &[Open]) -> Counts {
        let mut counts = Counts::default();
        for open in opens {
            add(open, &mut counts);
        }
        counts
    }

    #[test]
    fn readers_share_with_readers() {
        let first = Open::new(READ, 1);
        let counts = counted(&[first]);
        assert!(allowed(&Open::new(READ, 1), &counts));
        // A second reader that will not share reading is refused.
        assert!(!allowed(&Open::new(READ, 0), &counts));
        // A writer is refused: the reader shares no writing.
        assert!(!allowed(&Open::new(WRITE, 7), &counts));
    }

    #[test]
    fn attributes_alone_never_conflict() {
        let counts = counted(&[Open::new(READ | WRITE | DELETE, 0)]);
        let attributes = Open::new(0x80, 0);
        assert!(!attributes.counts());
        assert!(allowed(&Open::new(READ, 7), &Counts::default()));
        assert!(!allowed(&Open::new(READ, 7), &counts));
    }

    #[test]
    fn delete_needs_shared_delete() {
        let counts = counted(&[Open::new(READ, 1)]);
        assert!(!allowed(&Open::new(DELETE, 1), &counts));
        let counts = counted(&[Open::new(READ, 5)]);
        assert!(allowed(&Open::new(DELETE, 1), &counts));
    }

    #[test]
    fn remove_undoes_add() {
        let a = Open::new(READ | WRITE, 3);
        let b = Open::new(READ, 7);
        let mut counts = counted(&[a, b]);
        remove(&a, &mut counts);
        assert_eq!(counts, counted(&[b]));
    }

    #[test]
    fn link_share_access_delete_and_non_primary_stream() {
        let primary_open = Open::new(READ, 1); // no shared_delete
        let mut sc = Counts::default();
        let mut lc = LinkCounts::default();
        add(&primary_open, &mut sc);
        add_link(&primary_open, &mut lc, 0);

        // Delete on same link fails because primary_open didn't share delete.
        let del = Open::new(DELETE, 7);
        assert!(!allowed_link(&del, &sc, Some(&lc), 0));
        // Non-primary stream open with DELETE does not count as a link deleter.
        assert!(allowed_link(
            &del,
            &sc,
            Some(&lc),
            IO_SHARE_ACCESS_NON_PRIMARY_STREAM
        ));
        add_link(&del, &mut lc, IO_SHARE_ACCESS_NON_PRIMARY_STREAM);
        assert_eq!(lc.open, 2);
        assert_eq!(lc.deleters, 0);
        assert_eq!(lc.shared_delete, 1);
        remove_link(&del, &mut lc, IO_SHARE_ACCESS_NON_PRIMARY_STREAM);
        assert_eq!(lc.open, 1);
        assert_eq!(lc.shared_delete, 0);
    }

    #[test]
    fn allowed_link_checks_read_write_stream_delete_and_flags() {
        // Existing open holds READ | WRITE | DELETE without sharing any of them.
        let excl = Open::new(READ | WRITE | DELETE, 0);
        let sc = counted(&[excl]);

        // Read and write conflicts fail unless bypassed by DONT_CHECK flags.
        let req_r = Open::new(READ, 7);
        assert!(!allowed_link(&req_r, &sc, None, 0));
        assert!(allowed_link(
            &req_r,
            &sc,
            None,
            IO_SHARE_ACCESS_DONT_CHECK_READ
        ));

        let req_w = Open::new(WRITE, 7);
        assert!(!allowed_link(&req_w, &sc, None, 0));
        assert!(allowed_link(
            &req_w,
            &sc,
            None,
            IO_SHARE_ACCESS_DONT_CHECK_WRITE
        ));

        // Stream-only delete check (link_counts == None) conflicts on DELETE
        // and when existing deleter does not allow non-shared-delete open.
        let req_d = Open::new(DELETE, 7);
        assert!(!allowed_link(&req_d, &sc, None, 0));
        assert!(allowed_link(
            &req_d,
            &sc,
            None,
            IO_SHARE_ACCESS_DONT_CHECK_DELETE
        ));

        let no_share_del = Open::new(0, 3); // no DELETE, no shared_delete
        assert!(!allowed_link(&no_share_del, &sc, None, 0));

        // With link_counts == Some(&lc), primary add/remove tracks deleters.
        let mut lc = LinkCounts::default();
        let del_open = Open::new(DELETE, 7);
        add_link(&del_open, &mut lc, 0);
        assert_eq!(lc.deleters, 1);
        assert!(!allowed_link(
            &no_share_del,
            &Counts::default(),
            Some(&lc),
            0
        ));
        assert!(allowed_link(
            &Open::new(DELETE, 7),
            &Counts::default(),
            Some(&lc),
            0
        ));
        remove_link(&del_open, &mut lc, 0);
        assert_eq!(lc, LinkCounts::default());
    }
}
