//! Mounting a volume: which registered file system is asked, in which
//! order, and what each answer means for the walk.
//!
//! The rules are the documented ones:
//!
//! - A file system registers on the queue for its device type, a new one
//!   at the head, a low-priority one just ahead of the last, which is RAW
//!   ([`IoRegisterFileSystem`]).
//! - The mount request goes to each file system that may claim the volume
//!   until one takes it; a recognizer that knows the volume has its file
//!   system loaded, and the request is made again ([volume recognition]).
//! - A block marked `VPB_RAW_MOUNT` is for RAW alone ([`VPB`]).
//!
//! Measured on Windows 10 19045.2006, on an unformatted disk, on one whose
//! boot sector cannot be read and on a CD drive with no disc in it: an open
//! of the device itself mounts RAW; an open of a name on it fails with
//! `STATUS_UNRECOGNIZED_VOLUME`, `STATUS_IO_DEVICE_ERROR` and
//! `STATUS_NO_MEDIA_IN_DEVICE`, so RAW is not asked and the file systems'
//! answer is the open's.
//!
//! NK's own choices (`doc/BUGS.md`): every file system is asked, whatever
//! the one before it answered; where the answers differ, the last one is
//! the open's; and a queue that changed during a request is walked from its
//! head again, so that a file system registered meanwhile is asked.
//!
//! [`IoRegisterFileSystem`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfilesystem
//! [volume recognition]: https://learn.microsoft.com/en-us/previous-versions/windows/drivers/ifs/how-the-volume-is-recognized
//! [`VPB`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_vpb

/// The queues file systems register on (`IoRegisterFileSystem`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Queue {
    Disk,
    CdRom,
    Tape,
    Network,
}

/// The queue a control device of type `device_type` registers on:
/// `FILE_DEVICE_DISK_FILE_SYSTEM`, `FILE_DEVICE_CD_ROM_FILE_SYSTEM`,
/// `FILE_DEVICE_TAPE_FILE_SYSTEM`, `FILE_DEVICE_NETWORK_FILE_SYSTEM`.
/// Any other registers on none.
pub fn registration_queue(device_type: u32) -> Option<Queue> {
    match device_type {
        0x08 => Some(Queue::Disk),
        0x03 => Some(Queue::CdRom),
        0x20 => Some(Queue::Tape),
        0x14 => Some(Queue::Network),
        _ => None,
    }
}

/// The queue whose file systems are asked to mount a volume on a device
/// of type `device_type`, one of those that have a `VPB`: a disk or
/// virtual disk the disk queue, a CD-ROM the CD-ROM queue, a tape the
/// tape queue.
pub fn mount_queue(device_type: u32) -> Queue {
    match device_type {
        0x07 | 0x24 => Queue::Disk,
        0x02 => Queue::CdRom,
        _ => Queue::Tape,
    }
}

/// What the walk does with the file system at `index` of a queue of
/// `len`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// Send it the mount request.
    Ask,
    /// Pass it over for the next.
    Skip,
    /// End the walk: nothing after it is asked.
    Stop,
}

/// Whether the file system at `index` of `len` is asked to mount. The
/// last on a queue is RAW, asked only when the open allows a raw mount;
/// a block marked `VPB_RAW_MOUNT` (`raw_block`) is offered to it alone.
pub fn offer(index: usize, len: usize, allow_raw: bool, raw_block: bool) -> Offer {
    let raw = index + 1 == len;
    if raw && !allow_raw {
        Offer::Stop
    } else if raw_block && !raw {
        Offer::Skip
    } else {
        Offer::Ask
    }
}

pub const STATUS_FS_DRIVER_REQUIRED: u32 = 0xC000_019C;

/// What the walk does after a file system's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// It mounted the volume.
    Mounted,
    /// A file-system recognizer recognized the volume (`STATUS_FS_DRIVER_REQUIRED`):
    /// send it `IRP_MN_LOAD_FILE_SYSTEM` and restart the walk.
    LoadFileSystem,
    /// Ask the next one.
    Continue,
    /// File systems registered or went meanwhile: from the head again.
    Restart,
}

/// The walk's next step after a file system answered `status`.
/// `changed`: a file system registered or unregistered during the
/// request.
pub fn next(status: u32, changed: bool) -> Next {
    if status as i32 >= 0 {
        Next::Mounted
    } else if status == STATUS_FS_DRIVER_REQUIRED {
        Next::LoadFileSystem
    } else if changed {
        Next::Restart
    } else {
        Next::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS_IO_DEVICE_ERROR: u32 = 0xC000_0185;
    const STATUS_NO_MEDIA_IN_DEVICE: u32 = 0xC000_0013;
    const STATUS_UNRECOGNIZED_VOLUME: u32 = 0xC000_014F;

    #[test]
    fn queues() {
        assert_eq!(registration_queue(0x08), Some(Queue::Disk));
        assert_eq!(registration_queue(0x03), Some(Queue::CdRom));
        assert_eq!(registration_queue(0x20), Some(Queue::Tape));
        assert_eq!(registration_queue(0x14), Some(Queue::Network));
        assert_eq!(registration_queue(0x07), None);
        assert_eq!(mount_queue(0x07), Queue::Disk);
        assert_eq!(mount_queue(0x24), Queue::Disk);
        assert_eq!(mount_queue(0x02), Queue::CdRom);
        assert_eq!(mount_queue(0x1F), Queue::Tape);
    }

    #[test]
    fn who_is_asked() {
        // RAW, alone or not, only when a raw mount is allowed.
        assert_eq!(offer(0, 1, false, false), Offer::Stop);
        assert_eq!(offer(0, 1, true, false), Offer::Ask);
        assert_eq!(offer(0, 2, false, false), Offer::Ask);
        assert_eq!(offer(1, 2, false, false), Offer::Stop);
        assert_eq!(offer(1, 2, true, false), Offer::Ask);
        // A block marked for raw mounts goes to RAW alone.
        assert_eq!(offer(0, 2, true, true), Offer::Skip);
        assert_eq!(offer(1, 2, true, true), Offer::Ask);
    }

    #[test]
    fn answers() {
        assert_eq!(next(0, false), Next::Mounted);
        assert_eq!(next(0, true), Next::Mounted);
        for status in [STATUS_UNRECOGNIZED_VOLUME, STATUS_NO_MEDIA_IN_DEVICE] {
            assert_eq!(next(status, false), Next::Continue);
            assert_eq!(next(status, true), Next::Restart);
        }
        assert_eq!(next(STATUS_FS_DRIVER_REQUIRED, false), Next::LoadFileSystem);
    }

    /// The status an open gets, and whether RAW mounted, when the file
    /// systems of a queue ahead of RAW answer `answers`.
    fn walk(answers: &[u32], allow_raw: bool) -> (u32, bool) {
        let mut status = STATUS_UNRECOGNIZED_VOLUME;
        for index in 0..=answers.len() {
            if offer(index, answers.len() + 1, allow_raw, false) == Offer::Stop {
                break;
            }
            // RAW takes what it is asked to.
            status = answers.get(index).copied().unwrap_or(0);
            if next(status, false) == Next::Mounted {
                return (status, index == answers.len());
            }
        }
        (status, false)
    }

    /// What Windows 10 19045.2006 answers, a name on the volume and then
    /// the device itself opened.
    #[test]
    fn a_walk_ends_as_measured() {
        for status in [
            STATUS_UNRECOGNIZED_VOLUME,
            STATUS_IO_DEVICE_ERROR,
            STATUS_NO_MEDIA_IN_DEVICE,
        ] {
            assert_eq!(walk(&[status, status], false), (status, false));
            assert_eq!(walk(&[status, status], true), (0, true));
        }
    }
}
