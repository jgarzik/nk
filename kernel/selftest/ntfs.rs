//! Live tests against Microsoft's unmodified NTFS file system driver
//! (`ntfs.sys`, 10.0.19041.1949) on real NTFS 3.1 GPT volumes (`tools/ntfsdisk.py`):
//!
//! - `ntfs.load` / `ntfs.read`: boot `ntfs.sys` + `clfs.sys` + `fltmgr.sys` +
//!   `ksecdd.sys` + `cng.sys` + `pcw.sys`, mount `C:`, verify `\Ntfs` control
//!   device, read resident `$DATA`, non-resident `$DATA`, Alternate Data Stream
//!   (`HELLO.TXT:stream1`), long filename, empty file, directory listing, and
//!   volume attribute info (`NTFS`).
//! - `ntfs.write`: create subdirectory + child file, write/extend/overwrite/truncate
//!   `NKWRITE.BIN`, create hard link `HARDLINK.BIN` (`FileLinkInformation`),
//!   rename `EMPTY.TXT` -> `RENAMED.TXT`, make and delete a new `EMPTY.TXT`
//!   that inherits the renamed file's creation time through the tunnel
//!   cache, delete `HELLO.TXT`, set & query EAs,
//!   flush & dismount cleanly; host `ntfsfix -n` + `fls` + `ntfscat` verifies.
//! - `ntfs.recovery`: write + flush `COMMITTED.TXT` alongside live `clfs.sys`,
//!   verify `FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME`, force and verify a
//!   fresh NTFS remount (`io::mount::mount_count()` increments) with `$LogFile`
//!   restart, confirm persisted bytes across remount, cleanly dismount, and
//!   verify on host (`ntfsfix -n` + `ntfscat`).
//! - `ntfs.pagefile`: activate `\??\C:\pagefile.sys` (16 MiB) via
//!   `ZwCreatePagingFile` over live `ntfs.sys`, swap out 512 private pages
//!   (2 MiB), verify RAM reclamation, demand-fault back bit-for-bit, clean
//!   teardown.

use crate::io::file::{self, OpenRequest};
use crate::test::{Group, Report};
use alloc::vec;
use alloc::vec::Vec;
use nk_bootinfo::BootInfo;
use nk_disk::pattern::{self, ORIGINAL, SECTOR};
use nk_ntabi::status::*;

pub(super) static READ: Group = Group {
    names: &["ntfs.load", "ntfs.read"],
    run: run_read,
    manual: true,
};

pub(super) static WRITE: Group = Group {
    names: &["ntfs.hive", "ntfs.write"],
    run: run_write,
    manual: true,
};

pub(super) static RECOVERY: Group = Group {
    names: &["ntfs.recovery"],
    run: run_recovery,
    manual: true,
};

pub(super) static PAGEFILE: Group = Group {
    names: &["ntfs.pagefile"],
    run: run_pagefile,
    manual: true,
};

pub(super) static CRASH_SEED: Group = Group {
    names: &["ntfs.crash_seed"],
    run: run_crash_seed,
    manual: true,
};

pub(super) static CRASH_REPLAY: Group = Group {
    names: &["ntfs.crash_replay"],
    run: run_crash_replay,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[
    &READ,
    &WRITE,
    &RECOVERY,
    &PAGEFILE,
    &CRASH_SEED,
    &CRASH_REPLAY,
];

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const DELETE_ACCESS: u32 = 0x0001_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_READ_EA: u32 = 0x0000_0008;
const FILE_WRITE_EA: u32 = 0x0000_0010;
const SHARE_ALL: u32 = 0x7;

const FILE_SUPERSEDE: u32 = 0;
const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_OVERWRITE_IF: u32 = 5;

const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;

const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const FILE_BASIC_INFORMATION: u32 = 4;
const FILE_RENAME_INFORMATION: u32 = 10;
const FILE_LINK_INFORMATION: u32 = 11;
const FILE_DISPOSITION_INFORMATION: u32 = 13;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;
const FILE_FS_ATTRIBUTE_INFORMATION: u32 = 5;
const FILE_BOTH_DIRECTORY_INFORMATION: u32 = 3;

const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;

const WRITE_FROM: usize = 64 * 1024;
const WRITE_TO: usize = 160 * 1024;
const OVERWRITE_AT: usize = 100 * 1024;
const OVERWRITE: usize = 1024;
const CUT_TO: usize = 140 * 1024;

fn written_byte(at: usize) -> u8 {
    ((at * 7 + 3) % 251) as u8
}

fn expected_written() -> Vec<u8> {
    (0..CUT_TO)
        .map(|at| match at {
            _ if at < WRITE_FROM => 0,
            _ if (OVERWRITE_AT..OVERWRITE_AT + OVERWRITE).contains(&at) => 0xEE,
            _ => written_byte(at),
        })
        .collect()
}

fn load_check() -> Result<(), &'static str> {
    if !crate::io::service::running("Ntfs") {
        return Err("ntfs.sys was not started");
    }
    let wide: Vec<u16> = "\\Ntfs".encode_utf16().collect();
    if !crate::object::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty()) {
        return Err("\\Ntfs control device is missing");
    }
    Ok(())
}

fn read_all(name: &str, room: usize) -> Result<Vec<u8>, &'static str> {
    let req = OpenRequest {
        desired_access: GENERIC_READ | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OPEN,
        create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        ..OpenRequest::new(name)
    };
    let (h, _) = file::open(&req).map_err(|st| {
        kprintln!("ntfs: open {name} failed: {st:#x}");
        "file on NTFS C: could not be opened"
    })?;
    let mut buf = vec![0u8; room];
    let res = file::read_at(h, 0, &mut buf);
    file::close(h);
    let res = res.map_err(|_| "file on NTFS C: could not be read")?;
    match res.status {
        STATUS_SUCCESS => buf.truncate(res.information),
        STATUS_END_OF_FILE => buf.clear(),
        st => {
            kprintln!("ntfs: read {name} status {st:#x}");
            return Err("file on NTFS C: read returned error");
        }
    }
    Ok(buf)
}

fn read_proof() -> Result<(), &'static str> {
    // 1. Resident $DATA file.
    let hello = read_all("\\??\\C:\\HELLO.TXT", 1024)?;
    if hello != b"NK reads NTFS\r\n" {
        kprintln!("ntfs: HELLO.TXT got {} bytes", hello.len());
        return Err("HELLO.TXT content mismatch");
    }

    // 2. Alternate Data Stream (`HELLO.TXT:stream1`).
    let ads = read_all("\\??\\C:\\HELLO.TXT:stream1", 1024)?;
    if ads != b"NK NTFS ADS payload\r\n" {
        kprintln!("ntfs: HELLO.TXT:stream1 got {} bytes", ads.len());
        return Err("HELLO.TXT:stream1 ADS mismatch");
    }

    // 3. Non-resident $DATA spanning 5 clusters (16 KiB + 100 bytes).
    let want_len = 32 * SECTOR + 100;
    let pat = read_all("\\??\\C:\\PATTERN.BIN", want_len + 4096)?;
    if pat.len() != want_len {
        kprintln!("ntfs: PATTERN.BIN len {} != {want_len}", pat.len());
        return Err("PATTERN.BIN length mismatch");
    }
    let mut sector_buf = [0u8; SECTOR];
    for (i, chunk) in pat.chunks(SECTOR).enumerate() {
        pattern::fill(&mut sector_buf, i as u64, ORIGINAL);
        if chunk != &sector_buf[..chunk.len()] {
            return Err("PATTERN.BIN data mismatch");
        }
    }

    // 4. Long filename.
    let long = read_all("\\??\\C:\\Long File Name.txt", 1024)?;
    if long != b"a name longer than 8.3 on NTFS\r\n" {
        return Err("Long File Name.txt mismatch");
    }

    // 5. Empty file.
    let empty = read_all("\\??\\C:\\EMPTY.TXT", 1024)?;
    if !empty.is_empty() {
        return Err("EMPTY.TXT was not empty");
    }

    // 6. Volume attribute info -> FileSystemName must be "NTFS".
    let root_req = OpenRequest {
        desired_access: GENERIC_READ | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OPEN,
        create_options: FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\")
    };
    let (root, _) = file::open(&root_req).map_err(|_| "open C:\\ failed")?;
    let mut attr_buf = vec![0u8; 256];
    let qv = file::query_volume_information(root, FILE_FS_ATTRIBUTE_INFORMATION, &mut attr_buf);
    // Also enumerate root directory via ZwQueryDirectoryFile.
    let mut dir_buf = vec![0u8; 4096];
    let qd = file::query_directory(
        root,
        FILE_BOTH_DIRECTORY_INFORMATION,
        None,
        1, // SL_RESTART_SCAN
        0,
        &mut dir_buf,
    );
    file::close(root);
    let qv = qv.map_err(|_| "query_volume_information failed")?;
    if qv.status != STATUS_SUCCESS || qv.information < 16 {
        return Err("FileFsAttributeInformation failed");
    }
    let name_len =
        u32::from_le_bytes([attr_buf[8], attr_buf[9], attr_buf[10], attr_buf[11]]) as usize;
    let ntfs_utf16: Vec<u8> = "NTFS".encode_utf16().flat_map(u16::to_le_bytes).collect();
    if name_len != ntfs_utf16.len() || &attr_buf[12..12 + name_len] != ntfs_utf16.as_slice() {
        return Err("volume FileSystemName is not NTFS");
    }
    let qd = qd.map_err(|_| "query_directory failed")?;
    if qd.status != STATUS_SUCCESS || qd.information == 0 {
        return Err("root directory listing returned no entries");
    }

    Ok(())
}

fn lock_and_dismount_c() -> Result<(), &'static str> {
    const LOCK_RETRY_DELAY_100NS: i64 = -(20 * 10_000); // 20 ms relative
    const LOCK_MAX_ATTEMPTS: usize = 250; // up to 5 s under emulated TCG

    let req = OpenRequest {
        desired_access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OPEN,
        create_options: FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:")
    };
    let (vol, _) = file::open(&req).map_err(|st| {
        kprintln!("ntfs: open \\??\\C: for dismount failed: {st:#x}");
        "could not open volume C: for dismount"
    })?;
    let res = (|| -> Result<(), &'static str> {
        let fl = file::flush(vol).map_err(|_| "flush volume C: failed")?;
        if !nt_success(fl.status) {
            kprintln!("ntfs: flush \\??\\C: returned {:#x}", fl.status);
            return Err("flush volume C: returned error");
        }
        // Unmodified ntfs.sys spawns asynchronous mount-time workers (such as
        // $Extend\$Deleted scanning and $TxfLog cleanup) that briefly hold
        // handles on the volume after IRP_MN_MOUNT_VOLUME completes, causing
        // FSCTL_LOCK_VOLUME to return STATUS_ACCESS_DENIED until they close.
        let mut lk_status = STATUS_ACCESS_DENIED;
        for attempt in 0..LOCK_MAX_ATTEMPTS {
            let lk = file::fs_control(vol, FSCTL_LOCK_VOLUME, &[], &mut [])
                .map_err(|_| "FSCTL_LOCK_VOLUME on C: failed")?;
            lk_status = lk.status;
            if nt_success(lk_status) || lk_status != STATUS_ACCESS_DENIED {
                break;
            }
            if attempt + 1 < LOCK_MAX_ATTEMPTS {
                let retry_delay = LOCK_RETRY_DELAY_100NS;
                // SAFETY: relative delay at PASSIVE_LEVEL with no dispatcher object.
                unsafe {
                    crate::kcore::exports::KeDelayExecutionThread(0, 0, &raw const retry_delay);
                }
            }
        }
        if !nt_success(lk_status) {
            kprintln!("ntfs: FSCTL_LOCK_VOLUME returned {:#x}", lk_status);
            return Err("FSCTL_LOCK_VOLUME on C: returned error");
        }
        let dm = file::fs_control(vol, FSCTL_DISMOUNT_VOLUME, &[], &mut [])
            .map_err(|_| "FSCTL_DISMOUNT_VOLUME on C: failed")?;
        if !nt_success(dm.status) {
            kprintln!("ntfs: FSCTL_DISMOUNT_VOLUME returned {:#x}", dm.status);
            return Err("FSCTL_DISMOUNT_VOLUME on C: returned error");
        }
        Ok(())
    })();
    file::close(vol);
    res
}

fn build_rename_or_link_info(target: &str, replace_if_exists: bool) -> Vec<u8> {
    let wide: Vec<u16> = target.encode_utf16().collect();
    let name_bytes = wide.len() * 2;
    let mut buf = vec![0u8; 20 + name_bytes];
    buf[0] = u8::from(replace_if_exists);
    // RootDirectory (bytes 8..16) = 0
    buf[16..20].copy_from_slice(&(name_bytes as u32).to_le_bytes());
    for (i, &u) in wide.iter().enumerate() {
        buf[20 + i * 2..22 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    buf
}

fn write_proof() -> Result<(), &'static str> {
    // 1. Create SUBDIR and SUBDIR\CHILD.TXT.
    let dir_req = OpenRequest {
        desired_access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_CREATE,
        create_options: FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\SUBDIR")
    };
    let (dh, _) = file::open(&dir_req).map_err(|st| {
        kprintln!("ntfs: mkdir SUBDIR failed: {st:#x}");
        "failed to create SUBDIR on NTFS"
    })?;
    file::close(dh);
    let watch = SubdirWatch::start()?;

    let child_req = OpenRequest {
        desired_access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OVERWRITE_IF,
        create_options: FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\SUBDIR\\CHILD.TXT")
    };
    let (ch, _) = file::open(&child_req).map_err(|_| "failed to create SUBDIR\\CHILD.TXT")?;
    let w = file::write_at(ch, 0, b"created inside NTFS subdir\r\n")
        .map_err(|_| "write CHILD.TXT failed")?;
    if w.status != STATUS_SUCCESS {
        file::close(ch);
        return Err("write CHILD.TXT returned error");
    }
    file::flush(ch).ok();
    file::close(ch);
    watch.expect_added("CHILD.TXT")?;

    // 2. Create NKWRITE.BIN, write hole + pattern + overwrite + truncate,
    //    set & query Extended Attribute, and create hard link HARDLINK.BIN.
    let wreq = OpenRequest {
        desired_access: GENERIC_READ | GENERIC_WRITE | FILE_READ_EA | FILE_WRITE_EA | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_SUPERSEDE,
        create_options: FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\NKWRITE.BIN")
    };
    let (wh, _) = file::open(&wreq).map_err(|st| {
        kprintln!("ntfs: create NKWRITE.BIN failed: {st:#x}");
        "failed to create NKWRITE.BIN on NTFS"
    })?;
    let body: Vec<u8> = (WRITE_FROM..WRITE_TO).map(written_byte).collect();
    let res =
        file::write_at(wh, WRITE_FROM as i64, &body).map_err(|_| "write NKWRITE.BIN failed")?;
    if res.status != STATUS_SUCCESS || res.information != body.len() {
        file::close(wh);
        return Err("write NKWRITE.BIN incomplete");
    }
    let patch = vec![0xEEu8; OVERWRITE];
    let res = file::write_at(wh, OVERWRITE_AT as i64, &patch).map_err(|_| "overwrite failed")?;
    if res.status != STATUS_SUCCESS || res.information != patch.len() {
        file::close(wh);
        return Err("overwrite NKWRITE.BIN incomplete");
    }
    let eof = (CUT_TO as i64).to_le_bytes();
    let res = file::set_information(wh, FILE_END_OF_FILE_INFORMATION, &eof)
        .map_err(|_| "truncate NKWRITE.BIN failed")?;
    if res.status != STATUS_SUCCESS {
        file::close(wh);
        return Err("truncate NKWRITE.BIN returned error");
    }

    // Set and query an Extended Attribute (`NKTAG=ok`) on NKWRITE.BIN.
    let mut ea_in = Vec::new();
    ea_in.extend_from_slice(&0u32.to_le_bytes()); // NextEntryOffset
    ea_in.push(0); // Flags
    ea_in.push(5); // EaNameLength ("NKTAG")
    ea_in.extend_from_slice(&2u16.to_le_bytes()); // EaValueLength ("ok")
    ea_in.extend_from_slice(b"NKTAG\0ok");
    // SAFETY: kernel-mode selftest exercising EA set/query on an NTFS handle.
    let krq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let ea_set = file::set_ea_captured(wh, &ea_in, &krq).map_err(|_| "set_ea on NTFS failed")?;
    if ea_set.status != STATUS_SUCCESS {
        kprintln!("ntfs: set_ea status {:#x}", ea_set.status);
        file::close(wh);
        return Err("set_ea on NTFS returned error");
    }
    let mut ea_out = vec![0u8; 128];
    let ea_get = file::query_ea_as(
        &krq,
        wh,
        crate::syscall::capture::IoBuffer::of_mut(&mut ea_out),
        true,
        None,
        None,
        true,
    )
    .map_err(|_| "query_ea on NTFS failed")?;
    if ea_get.status != STATUS_SUCCESS
        || !ea_out[..ea_get.information]
            .windows(5)
            .any(|w| w == b"NKTAG")
    {
        kprintln!(
            "ntfs: query_ea status {:#x} len {}",
            ea_get.status,
            ea_get.information
        );
        file::close(wh);
        return Err("query_ea did not return NKTAG");
    }

    // Create NTFS hard link HARDLINK.BIN pointing to NKWRITE.BIN (same directory).
    let link_info = build_rename_or_link_info("HARDLINK.BIN", true);
    let lres = file::set_information(wh, FILE_LINK_INFORMATION, &link_info)
        .map_err(|_| "FileLinkInformation failed")?;
    if lres.status != STATUS_SUCCESS {
        kprintln!("ntfs: FileLinkInformation status {:#x}", lres.status);
        file::close(wh);
        return Err("FileLinkInformation returned error");
    }

    file::flush(wh).ok();
    file::close(wh);

    // Verify reading back through the hard link matches byte-for-byte.
    let read_link = read_all("\\??\\C:\\HARDLINK.BIN", CUT_TO + 4096)?;
    if read_link != expected_written() {
        return Err("HARDLINK.BIN readback mismatch");
    }

    // 3. Rename EMPTY.TXT -> RENAMED.TXT (same directory).
    let ren_req = OpenRequest {
        desired_access: DELETE_ACCESS | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OPEN,
        create_options: FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\EMPTY.TXT")
    };
    let (rh, _) = file::open(&ren_req).map_err(|_| "open EMPTY.TXT for rename failed")?;
    let ren_info = build_rename_or_link_info("RENAMED.TXT", true);
    let rres = file::set_information(rh, FILE_RENAME_INFORMATION, &ren_info)
        .map_err(|_| "rename EMPTY.TXT failed")?;
    file::close(rh);
    if rres.status != STATUS_SUCCESS {
        kprintln!("ntfs: rename status {:#x}", rres.status);
        return Err("rename EMPTY.TXT returned error");
    }

    // 3b. A file made under the name just renamed away gets the renamed
    // file's creation time back from the tunnel cache (ntfs.sys's
    // FsRtlAddToTunnelCacheEx / FsRtlFindInTunnelCacheEx). Delete it again.
    let renamed = creation_time("\\??\\C:\\RENAMED.TXT", FILE_OPEN)?;
    let tunnelled = creation_time("\\??\\C:\\EMPTY.TXT", FILE_CREATE)?;
    if tunnelled != renamed {
        kprintln!("ntfs: tunnelled creation time {tunnelled:#x}, renamed file's {renamed:#x}");
        return Err(
            "a new EMPTY.TXT did not get RENAMED.TXT's creation time from the tunnel cache",
        );
    }

    // 4. Delete HELLO.TXT.
    let del_req = OpenRequest {
        desired_access: DELETE_ACCESS | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OPEN,
        create_options: FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\HELLO.TXT")
    };
    let (dh, _) = file::open(&del_req).map_err(|_| "open HELLO.TXT for delete failed")?;
    let dres = file::set_information(dh, FILE_DISPOSITION_INFORMATION, &[1u8])
        .map_err(|_| "delete HELLO.TXT failed")?;
    file::close(dh);
    if dres.status != STATUS_SUCCESS {
        return Err("delete HELLO.TXT returned error");
    }

    // Flush & cleanly dismount volume C: so host ntfsfix -n sees a clean volume.
    lock_and_dismount_c()?;
    Ok(())
}

/// A directory-change watch on `C:\\SUBDIR`: `ntfs.sys` keeps it with
/// `FsRtlNotifyFilterChangeDirectoryLite` and reports to it with
/// `FsRtlNotifyFilterReportChangeLiteEx`.
struct SubdirWatch {
    dir: u64,
    event: nk_ntabi::ob::Handle,
    iosb: alloc::boxed::Box<nk_ntabi::io::IO_STATUS_BLOCK>,
    records: Vec<u8>,
}

impl SubdirWatch {
    fn start() -> Result<Self, &'static str> {
        use crate::syscall::zw;
        use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
        const FILE_LIST_DIRECTORY: u32 = 0x0001;
        const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0001;
        const OBJ_KERNEL_HANDLE: u32 = 0x0200;
        const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
        const NOTIFICATION_EVENT: u32 = 0;

        let req = OpenRequest {
            desired_access: FILE_LIST_DIRECTORY,
            share_access: SHARE_ALL,
            disposition: FILE_OPEN,
            create_options: FILE_DIRECTORY_FILE,
            ..OpenRequest::new("\\??\\C:\\SUBDIR")
        };
        let (dir, _) = file::open(&req).map_err(|_| "open SUBDIR to watch failed")?;
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: core::ptr::null_mut(),
            Attributes: OBJ_KERNEL_HANDLE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut event = Handle::NULL;
        // SAFETY: kernel-mode arguments: a local handle slot and attributes.
        let st = unsafe {
            zw::ZwCreateEvent(
                &raw mut event,
                EVENT_ALL_ACCESS,
                &raw const oa,
                NOTIFICATION_EVENT,
                0,
            )
        };
        if st != STATUS_SUCCESS {
            file::close(dir);
            return Err("ZwCreateEvent for the SUBDIR watch failed");
        }
        let mut watch = Self {
            dir,
            event,
            iosb: alloc::boxed::Box::new(nk_ntabi::io::IO_STATUS_BLOCK {
                Status: STATUS_PENDING,
                Information: 0,
            }),
            records: vec![0u8; 512],
        };
        // SAFETY: an asynchronous directory handle, an event, and an IOSB
        // and buffer that `watch` keeps alive until the IRP completes (drop
        // closes the handle first, which completes it).
        let st = unsafe {
            zw::ZwNotifyChangeDirectoryFile(
                Handle::from_u64(watch.dir),
                watch.event,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut *watch.iosb,
                watch.records.as_mut_ptr().cast(),
                watch.records.len() as u32,
                FILE_NOTIFY_CHANGE_FILE_NAME,
                0,
            )
        };
        if st != STATUS_PENDING {
            kprintln!("ntfs: SUBDIR watch: {st:#x}");
            return Err("ZwNotifyChangeDirectoryFile did not pend on ntfs.sys");
        }
        Ok(watch)
    }

    /// The watch completed with one `FILE_ACTION_ADDED` record for `name`.
    fn expect_added(self, name: &str) -> Result<(), &'static str> {
        use crate::syscall::zw;
        const FILE_ACTION_ADDED: u32 = 1;
        let timeout: i64 = -50_000_000; // 5 s
        // SAFETY: the watch's event handle and a local timeout.
        let st = unsafe { zw::ZwWaitForSingleObject(self.event, 0, &raw const timeout) };
        if st != STATUS_SUCCESS {
            return Err("SUBDIR watch did not complete when CHILD.TXT was made");
        }
        let (status, len) = (self.iosb.Status, self.iosb.Information);
        let r = &self.records;
        let word = |at: usize| u32::from_le_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
        let want: Vec<u16> = name.encode_utf16().collect();
        let name_len = word(8) as usize;
        let got: Vec<u16> = r[12..12 + name_len.min(r.len() - 12)]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        if status != STATUS_SUCCESS || len < 12 + name_len || word(0) != 0 {
            kprintln!("ntfs: SUBDIR watch: {status:#x} information {len}");
            return Err("SUBDIR watch completed without one record");
        }
        if word(4) != FILE_ACTION_ADDED || got != want {
            return Err("SUBDIR watch record is not FILE_ACTION_ADDED CHILD.TXT");
        }
        Ok(())
    }
}

impl Drop for SubdirWatch {
    fn drop(&mut self) {
        file::close(self.dir);
        let _ = crate::syscall::zw::ZwClose(self.event);
    }
}

/// The creation time of `path`, opened with `disposition`; a file this
/// makes is deleted again when the handle closes.
/// The files of a hive that a user puts beside one another and names as they
/// like. A log that is a reparse point is refused and neither it nor what it
/// leads to is touched; a name that is no text is that file and no other.
fn hive_files() -> Result<(), &'static str> {
    use super::dos_devices::expect;
    use crate::io::file::{Extra, KernelFile};
    use crate::syscall::nt;
    use nk_ntabi::io::UNICODE_STRING;
    use nk_ntabi::ob::{Handle, OBJ_CASE_INSENSITIVE, OBJECT_ATTRIBUTES};
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00AC;
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const VICTIM: &[u8] = b"not a log";
    const OLD_LOG: usize = 1 << 20;
    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().collect() };
    let joined =
        |a: &[u16], b: &str| -> Vec<u16> { a.iter().copied().chain(b.encode_utf16()).collect() };
    let open = |name: &[u16], disposition: u32| {
        let request = OpenRequest {
            desired_access: GENERIC_READ | GENERIC_WRITE | DELETE_ACCESS | SYNCHRONIZE,
            share_access: SHARE_ALL,
            disposition,
            create_options: OpenRequest::new("").create_options | FILE_OPEN_REPARSE_POINT,
            ..OpenRequest::new("")
        };
        KernelFile::open_kernel_wide(&request, name, Extra::default()).map(|(file, _)| file)
    };
    let make = |name: &[u16], bytes: &[u8]| {
        let file = open(name, FILE_CREATE).map_err(|_| "a file could not be made")?;
        if bytes.is_empty() {
            return Ok(());
        }
        file.write_at(0, bytes)
            .map(|_| ())
            .map_err(|_| "a file could not be written")
    };
    // Up to `N` bytes of what the file has.
    let first = |name: &[u16]| -> Result<Vec<u8>, &'static str> {
        let file = open(name, FILE_OPEN).map_err(|_| "a file is not there")?;
        let mut bytes = vec![0u8; 16 * 1024];
        let read = file
            .read_at(0, &mut bytes)
            .map_err(|_| "a file could not be read")?;
        bytes.truncate(read.information);
        Ok(bytes)
    };
    let delete = |name: &[u16]| {
        open(name, FILE_OPEN)
            .map_err(|_| "a file to delete is not there")?
            .set_information(FILE_DISPOSITION_INFORMATION, &[1])
            .map(|_| ())
            .map_err(|_| "a file could not be deleted")
    };
    fn with<R>(name: &[u16], f: impl FnOnce(*const OBJECT_ATTRIBUTES) -> R) -> R {
        let bytes = (name.len() * 2) as u16;
        let name = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: name.as_ptr().cast_mut(),
        };
        f(&OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: Handle::NULL.as_raw(),
            ObjectName: &raw const name,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        })
    }
    let key_name = wide("\\Registry\\Machine\\NkHive");
    let load = |file: &[u16]| {
        with(&key_name, |key| {
            // SAFETY: the attributes and the names outlive the call.
            with(file, |file| unsafe { nt::NtLoadKey(key, file) })
        })
    };
    // SAFETY: the attributes and the name outlive the call.
    let unload = || with(&key_name, |key| unsafe { nt::NtUnloadKey(key) });
    let image = {
        let mut hive = nk_registry::Hive::new();
        let root = hive.root().map_err(|_| "no hive")?;
        nk_registry::save::save(&hive, root, 1).map_err(|_| "a hive could not be written")?
    };

    // A log that is a symbolic link to another file.
    let hive = wide("\\??\\C:\\NKLINK.DAT");
    let log = joined(&hive, ".LOG1");
    let victim = wide("\\??\\C:\\VICTIM.DAT");
    make(&hive, &image)?;
    make(&victim, VICTIM)?;
    make(&log, &[])?;
    // REPARSE_DATA_BUFFER: the name to follow, then the one to show.
    let target: Vec<u8> = victim.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let length = target.len() as u16;
    let mut data = Vec::new();
    data.extend_from_slice(&IO_REPARSE_TAG_SYMLINK.to_le_bytes());
    data.extend_from_slice(&(12 + 2 * length).to_le_bytes());
    data.extend_from_slice(&[0; 2]);
    for field in [0, length, length, length, 0, 0] {
        data.extend_from_slice(&field.to_le_bytes());
    }
    data.extend_from_slice(&target);
    data.extend_from_slice(&target);
    let control = |code: u32, data: &[u8]| {
        let (file, _) = file::open(&OpenRequest {
            create_options: OpenRequest::new("").create_options | FILE_OPEN_REPARSE_POINT,
            ..OpenRequest::new("\\??\\C:\\NKLINK.DAT.LOG1")
        })
        .map_err(|_| "the log is not there")?;
        let done = file::fs_control(file, code, data, &mut []);
        file::close(file);
        let status = done.map_or_else(|error| error.status().as_raw(), |done| done.status);
        expect("a reparse point set or deleted", status, STATUS_SUCCESS)
    };
    control(FSCTL_SET_REPARSE_POINT, &data)?;
    let loaded = load(&hive);
    if loaded == STATUS_SUCCESS {
        unload();
    }
    expect("NtLoadKey with a linked log", loaded, STATUS_ACCESS_DENIED)?;
    control(
        FSCTL_DELETE_REPARSE_POINT,
        &[&IO_REPARSE_TAG_SYMLINK.to_le_bytes()[..], &[0; 4]].concat(),
    )?;
    if first(&victim)? != VICTIM {
        return Err("a refused log was written to");
    }
    for name in [&hive, &log, &victim] {
        delete(name)?;
    }

    // An unpaired surrogate, a log longer than what a flush puts there, and
    // the file that a careless conversion of the name leads to.
    let mut hive = wide("\\??\\C:\\NK");
    let mut other = hive.clone();
    hive.push(0xD800);
    other.push(0xFFFD);
    let log = joined(&hive, ".LOG1");
    make(&hive, &image)?;
    make(&log, &vec![0u8; OLD_LOG])?;
    make(&other, VICTIM)?;
    expect("NtLoadKey", load(&hive), STATUS_SUCCESS)?;
    let flushed = (|| {
        let mut key = Handle::NULL;
        let opened = with(&key_name, |oa| {
            // SAFETY: the handle and the attributes outlive the call.
            unsafe { nt::NtOpenKey(&raw mut key, 0x000F_003F, oa) }
        });
        expect("NtOpenKey", opened, STATUS_SUCCESS)?;
        let mut text = wide("NkValue");
        let name = UNICODE_STRING {
            Length: 14,
            MaximumLength: 14,
            Buffer: text.as_mut_ptr(),
        };
        let value = 7u32;
        // SAFETY: the name and the value outlive the call.
        let set =
            unsafe { nt::NtSetValueKey(key, &raw const name, 0, 4, (&raw const value).cast(), 4) };
        let flushed = nt::NtFlushKey(key);
        nt::NtClose(key);
        expect("NtSetValueKey", set, STATUS_SUCCESS)?;
        expect("NtFlushKey", flushed, STATUS_SUCCESS)?;
        if open(&log, FILE_OPEN).is_ok() {
            return Err("a mounted hive's log could be opened");
        }
        Ok(())
    })();
    expect("NtUnloadKey", unload(), STATUS_SUCCESS)?;
    flushed?;
    if !first(&hive)?.windows(7).any(|bytes| bytes == b"NkValue") {
        return Err("a hive was not flushed to the file it was loaded from");
    }
    if first(&other)? != VICTIM {
        return Err("a hive was flushed to a file of another name");
    }
    let log_size = {
        let file = open(&log, FILE_OPEN).map_err(|_| "the log is not there")?;
        let mut standard = [0u8; 24];
        file.query_information(5, &mut standard)
            .map_err(|_| "the log has no size")?;
        u64::from_le_bytes(standard[8..16].try_into().map_err(|_| "a size")?)
    };
    if !first(&log)?.starts_with(b"regf") || log_size >= OLD_LOG as u64 {
        return Err("a log is not what the last flush put there");
    }
    for name in [&hive, &log, &other, &joined(&hive, ".LOG2")] {
        delete(name)?;
    }
    Ok(())
}

fn creation_time(path: &str, disposition: u32) -> Result<u64, &'static str> {
    let req = OpenRequest {
        desired_access: FILE_READ_ATTRIBUTES | DELETE_ACCESS | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition,
        create_options: FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new(path)
    };
    let (h, _) = file::open(&req).map_err(|st| {
        kprintln!("ntfs: open {path} failed: {st:#x}");
        "open for the creation time failed"
    })?;
    let mut basic = [0u8; 40];
    let res = file::query_information(h, FILE_BASIC_INFORMATION, &mut basic);
    let deleted = disposition != FILE_CREATE
        || file::set_information(h, FILE_DISPOSITION_INFORMATION, &[1u8])
            .is_ok_and(|r| r.status == STATUS_SUCCESS);
    file::close(h);
    if !deleted {
        return Err("deleting the file made for the creation time failed");
    }
    match res {
        Ok(r) if r.status == STATUS_SUCCESS => Ok(u64::from_le_bytes(
            *basic
                .first_chunk::<8>()
                .ok_or("short FileBasicInformation")?,
        )),
        _ => Err("FileBasicInformation query failed"),
    }
}

fn recovery_proof() -> Result<(), &'static str> {
    if !crate::io::service::running("CLFS") {
        return Err("clfs.sys was not started");
    }
    // 1. Write COMMITTED.TXT through live ntfs.sys.
    let req = OpenRequest {
        desired_access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OVERWRITE_IF,
        create_options: FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\COMMITTED.TXT")
    };
    let (h, _) = file::open(&req).map_err(|_| "create COMMITTED.TXT failed")?;
    let w = file::write_at(h, 0, b"ntfs-committed-record-v1\r\n")
        .map_err(|_| "write COMMITTED.TXT failed")?;
    if w.status != STATUS_SUCCESS {
        file::close(h);
        return Err("write COMMITTED.TXT returned error");
    }
    let fl = file::flush(h).map_err(|_| "flush COMMITTED.TXT failed");
    file::close(h);
    let fl = fl?;
    if !nt_success(fl.status) {
        return Err("flush COMMITTED.TXT returned error");
    }

    // 2. Verify clean flush, lock, and dismount of volume C:, then re-open
    // COMMITTED.TXT and confirm a fresh NTFS mount (`IRP_MN_MOUNT_VOLUME`)
    // occurred before reading the persisted bytes back.
    let mounts_before = crate::io::mount::mount_count();
    lock_and_dismount_c()?;

    // 3. Re-open COMMITTED.TXT after dismount -> must trigger fresh mount.
    let got = read_all("\\??\\C:\\COMMITTED.TXT", 1024)?;
    let mounts_after = crate::io::mount::mount_count();
    if mounts_after <= mounts_before {
        kprintln!("ntfs.recovery: mount count did not advance ({mounts_before} -> {mounts_after})");
        return Err("C: was not freshly remounted after FSCTL_DISMOUNT_VOLUME");
    }
    if got != b"ntfs-committed-record-v1\r\n" {
        return Err("COMMITTED.TXT lost across dismount/remount");
    }

    // 4. Reproduce the mount-time background handle race (ntfs.sys's own
    // asynchronous $TxfLog / $Extend\$Deleted workers can still hold handles
    // on C: briefly after remount) by holding a transient handle across
    // lock_and_dismount_c() and releasing it 40 ms later on a worker thread,
    // then verify clean dismount for the offline host ntfsfix/ntfscat check.
    let holder_req = OpenRequest {
        desired_access: GENERIC_READ | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OPEN,
        create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        ..OpenRequest::new("\\??\\C:\\COMMITTED.TXT")
    };
    let (transient_h, _) =
        file::open(&holder_req).map_err(|_| "open COMMITTED.TXT for transient holder failed")?;
    struct CloseCtx {
        item: nk_ntabi::ex::WORK_QUEUE_ITEM,
        handle: u64,
        done: nk_ntabi::ke::KEVENT,
    }
    /// # Safety
    /// `param` points to a live `CloseCtx` that remains valid until `done` is set.
    unsafe extern "C" fn close_later(param: *mut core::ffi::c_void) {
        // SAFETY: `param` points to `CloseCtx` kept alive until `done` is set.
        let ctx = unsafe { &mut *param.cast::<CloseCtx>() };
        let delay: i64 = -(40 * 10_000);
        // SAFETY: passive-level relative delay with no dispatcher object.
        unsafe { crate::kcore::exports::KeDelayExecutionThread(0, 0, &raw const delay) };
        file::close(ctx.handle);
        // SAFETY: `done` is an initialized notification event owned by caller.
        unsafe { crate::kcore::wait::set_event_raw(&raw mut ctx.done, 0) };
    }
    let mut ctx = CloseCtx {
        // SAFETY: `WORK_QUEUE_ITEM` is an all-zero-valid C struct initialized below.
        item: unsafe { core::mem::zeroed() },
        handle: transient_h,
        // SAFETY: `KEVENT` is an all-zero-valid C struct initialized by `KeInitializeEvent`.
        done: unsafe { core::mem::zeroed() },
    };
    // SAFETY: `ctx.done` is valid stack storage until waited on below.
    unsafe {
        crate::kcore::wait::init_event_raw(
            &raw mut ctx.done,
            crate::kcore::EventKind::Notification,
            false,
        )
    };
    ctx.item.WorkerRoutine = crate::kcore::seh::DriverFn::some(close_later);
    ctx.item.Parameter = (&raw mut ctx).cast();
    // SAFETY: `ctx` remains pinned on stack until `ctx.done` is signaled.
    unsafe {
        crate::executive::exports::ExQueueWorkItem(
            &raw mut ctx.item,
            nk_ntabi::ex::DELAYED_WORK_QUEUE,
        );
    }
    let dismount_res = lock_and_dismount_c();
    // SAFETY: always wait for the worker before `ctx` leaves scope.
    unsafe { crate::kcore::wait::wait(Some((&raw mut ctx.done).cast()), None) };
    dismount_res?;
    Ok(())
}

fn pagefile_proof() -> Result<(), &'static str> {
    use crate::memory;
    use crate::process::process;
    use crate::syscall::zw;
    use core::ffi::c_void;
    use nk_memory::protect::{MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE};
    use nk_ntabi::io::UNICODE_STRING;

    const PF_SIZE: i64 = 16 * 1024 * 1024;
    const TEST_PAGES: usize = 512; // 2 MiB
    const TEST_BYTES: usize = TEST_PAGES * memory::PAGE_SIZE;

    let mut path_u16: Vec<u16> = "\\??\\C:\\pagefile.sys".encode_utf16().collect();
    let ustr = UNICODE_STRING {
        Length: (path_u16.len() * 2) as u16,
        MaximumLength: (path_u16.len() * 2) as u16,
        Buffer: path_u16.as_mut_ptr(),
    };
    let min_sz = PF_SIZE;
    let max_sz = PF_SIZE;
    // SAFETY: valid kernel pointers for `ZwCreatePagingFile`.
    let st =
        unsafe { zw::ZwCreatePagingFile(&raw const ustr, &raw const min_sz, &raw const max_sz, 0) };
    if st != STATUS_SUCCESS {
        kprintln!("ntfs.pagefile: ZwCreatePagingFile failed: {st:#x}");
        return Err("ZwCreatePagingFile(\\??\\C:\\pagefile.sys) failed on NTFS");
    }
    if !memory::pagefile::has_pagefile() || !super::fat::verify_pagefile_fsrtl_recognized() {
        return Err("NTFS paging file not recognized by pagefile manager / FsRtl");
    }

    let proc_ref = process::create_minimal(b"nkntfspf.exe", process::system_ref(), false)
        .map_err(|_| "create_minimal failed")?;
    let proc = proc_ref.as_ptr();
    let mut apc_state = core::mem::MaybeUninit::<nk_ntabi::ke::KAPC_STATE>::zeroed();
    // SAFETY: `proc` is kept alive by `proc_ref`.
    unsafe { crate::process::exports::KeStackAttachProcess(proc, apc_state.as_mut_ptr()) };

    let res = (|| -> Result<(), &'static str> {
        let cur = (-1isize) as usize as *mut c_void;
        let mut base: *mut c_void = core::ptr::null_mut();
        let mut size: usize = TEST_BYTES;
        // SAFETY: attached to user process.
        let st = unsafe {
            zw::ZwAllocateVirtualMemory(
                nk_ntabi::ob::Handle::from_raw(cur),
                &raw mut base,
                0,
                &raw mut size,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if st != STATUS_SUCCESS || base.is_null() || size < TEST_BYTES {
            return Err("ZwAllocateVirtualMemory failed");
        }
        let mut page_buf = vec![0u64; memory::PAGE_SIZE / 8];
        for p in 0..TEST_PAGES {
            for (w, slot) in page_buf.iter_mut().enumerate() {
                *slot = ((p as u64) << 32) ^ (w as u64) ^ 0x55AA_4E54_4653_0000;
            }
            let dst = base.wrapping_byte_add(p * memory::PAGE_SIZE);
            let mut written = 0usize;
            // SAFETY: valid kernel buffer and user VA.
            let st_w = unsafe {
                zw::ZwWriteVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    dst,
                    page_buf.as_ptr().cast(),
                    memory::PAGE_SIZE,
                    &raw mut written,
                )
            };
            if st_w != STATUS_SUCCESS || written != memory::PAGE_SIZE {
                return Err("ZwWriteVirtualMemory fill failed");
            }
        }
        let space = proc_ref
            .space()
            .ok_or("user process has no address space")?;
        let free_before = memory::free_frame_count();
        let swapped = memory::trim::swap_out_space(space, TEST_PAGES, true);
        let free_after = memory::free_frame_count();
        if swapped != TEST_PAGES || free_after < free_before + (TEST_PAGES as u64 / 2) {
            return Err("swap_out_space did not swap and reclaim frames on NTFS pagefile");
        }

        let mut read_buf = vec![0u64; memory::PAGE_SIZE / 8];
        for p in 0..TEST_PAGES {
            let src = base.wrapping_byte_add(p * memory::PAGE_SIZE);
            let mut nread = 0usize;
            // SAFETY: valid kernel buffer and user VA.
            let st_r = unsafe {
                zw::ZwReadVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    src,
                    read_buf.as_mut_ptr().cast(),
                    memory::PAGE_SIZE,
                    &raw mut nread,
                )
            };
            if st_r != STATUS_SUCCESS || nread != memory::PAGE_SIZE {
                return Err("ZwReadVirtualMemory swap-in failed on NTFS pagefile");
            }
            for (w, &got) in read_buf.iter().enumerate() {
                let expect = ((p as u64) << 32) ^ (w as u64) ^ 0x55AA_4E54_4653_0000;
                if got != expect {
                    return Err("NTFS pagefile swap-in data mismatch");
                }
            }
        }
        let mut free_sz = 0usize;
        // SAFETY: release user allocation cleanly.
        let _ = unsafe {
            zw::ZwFreeVirtualMemory(
                nk_ntabi::ob::Handle::from_raw(cur),
                &raw mut base,
                &raw mut free_sz,
                MEM_RELEASE,
            )
        };
        Ok(())
    })();

    // SAFETY: paired with `KeStackAttachProcess`.
    unsafe { crate::process::exports::KeUnstackDetachProcess(apc_state.as_mut_ptr()) };
    drop(proc_ref);
    res?;
    crate::memory::pagefile::close_idle_pagefiles();
    lock_and_dismount_c()?;
    Ok(())
}

fn run_read(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::loader::boot_file("ntfs.sys").is_none() {
        r.skip_rest(format_args!("module ntfs.sys not provided"));
        return;
    }
    if let Err(why) = load_check() {
        r.fail("ntfs.load", format_args!("{why}"));
        r.skip_rest(format_args!("{why}"));
        return;
    }
    r.ok("ntfs.load");
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("ntfs.read", format_args!("{why}"));
        return;
    }
    r.check("ntfs.read", read_proof);
}

fn run_write(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::loader::boot_file("ntfs.sys").is_none() {
        r.skip_rest(format_args!("module ntfs.sys not provided"));
        return;
    }
    if let Err(why) = load_check() {
        r.fail("ntfs.write", format_args!("{why}"));
        return;
    }
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("ntfs.write", format_args!("{why}"));
        return;
    }
    r.check("ntfs.hive", hive_files);
    r.check("ntfs.write", write_proof);
}

fn run_recovery(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::loader::boot_file("ntfs.sys").is_none() {
        r.skip_rest(format_args!("module ntfs.sys not provided"));
        return;
    }
    if let Err(why) = load_check() {
        r.fail("ntfs.recovery", format_args!("{why}"));
        return;
    }
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("ntfs.recovery", format_args!("{why}"));
        return;
    }
    r.check("ntfs.recovery", recovery_proof);
}

fn run_pagefile(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::loader::boot_file("ntfs.sys").is_none() {
        r.skip_rest(format_args!("module ntfs.sys not provided"));
        return;
    }
    if let Err(why) = load_check() {
        r.fail("ntfs.pagefile", format_args!("{why}"));
        return;
    }
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("ntfs.pagefile", format_args!("{why}"));
        return;
    }
    r.check("ntfs.pagefile", pagefile_proof);
}

const CRASH_LOG_PAYLOAD: &[u8] = b"ntfs-crash-seeded-record-v1\r\n";
const CRASH_NESTED_PAYLOAD: &[u8] = b"nested-crash-entry\r\n";
const CRASH_RECOVERED_PAYLOAD: &[u8] = b"ntfs-post-crash-replay-ok\r\n";

fn crash_seed_proof() -> Result<(), &'static str> {
    if !crate::io::service::running("CLFS") {
        return Err("clfs.sys was not started");
    }
    // 1. Write and flush CRASH_LOG.TXT so ntfs.sys records $LogFile + data.
    let req = OpenRequest {
        desired_access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OVERWRITE_IF,
        create_options: FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\CRASH_LOG.TXT")
    };
    let (h, _) = file::open(&req).map_err(|_| "create CRASH_LOG.TXT failed")?;
    let w = file::write_at(h, 0, CRASH_LOG_PAYLOAD).map_err(|_| "write CRASH_LOG.TXT failed")?;
    if w.status != STATUS_SUCCESS {
        file::close(h);
        return Err("write CRASH_LOG.TXT returned error");
    }
    let fl = file::flush(h).map_err(|_| "flush CRASH_LOG.TXT failed");
    file::close(h);
    if !nt_success(fl?.status) {
        return Err("flush CRASH_LOG.TXT returned error");
    }

    // 2. Create CRASH_DIR and CRASH_DIR\ITEM.TXT, flush ITEM.TXT, and leave
    //    the volume mounted and dirty (no lock/dismount, no shutdown flush).
    let dir_req = OpenRequest {
        desired_access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_CREATE,
        create_options: FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\CRASH_DIR")
    };
    let (dh, _) = file::open(&dir_req).map_err(|_| "create CRASH_DIR failed")?;
    file::close(dh);

    let item_req = OpenRequest {
        desired_access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OVERWRITE_IF,
        create_options: FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\CRASH_DIR\\ITEM.TXT")
    };
    let (ih, _) = file::open(&item_req).map_err(|_| "create CRASH_DIR\\ITEM.TXT failed")?;
    let iw = file::write_at(ih, 0, CRASH_NESTED_PAYLOAD)
        .map_err(|_| "write CRASH_DIR\\ITEM.TXT failed")?;
    if iw.status != STATUS_SUCCESS {
        file::close(ih);
        return Err("write CRASH_DIR\\ITEM.TXT returned error");
    }
    let ifl = file::flush(ih).map_err(|_| "flush CRASH_DIR\\ITEM.TXT failed");
    file::close(ih);
    if !nt_success(ifl?.status) {
        return Err("flush CRASH_DIR\\ITEM.TXT returned error");
    }

    // Simulate sudden power loss while volume C: is still mounted and dirty
    // (skipping FSCTL_LOCK_VOLUME, FSCTL_DISMOUNT_VOLUME, and shutdown_flush).
    kprintln!("NK-CRASH-SEED-POWEROFF");
    crate::hal::power_off_or_halt()
}

fn crash_replay_proof() -> Result<(), &'static str> {
    if !crate::io::service::running("CLFS") {
        return Err("clfs.sys was not started");
    }
    // 1. Mount C: (unmodified ntfs.sys replays $LogFile from the unclean Boot 1
    //    shutdown) and verify the crash-seeded files survived intact.
    let log_bytes = read_all("\\??\\C:\\CRASH_LOG.TXT", 1024)?;
    if log_bytes != CRASH_LOG_PAYLOAD {
        kprintln!("ntfs.crash_replay: CRASH_LOG.TXT mismatch: {:?}", log_bytes);
        return Err("CRASH_LOG.TXT lost or corrupted across unclean crash replay");
    }
    let nested_bytes = read_all("\\??\\C:\\CRASH_DIR\\ITEM.TXT", 1024)?;
    if nested_bytes != CRASH_NESTED_PAYLOAD {
        return Err("CRASH_DIR\\ITEM.TXT lost or corrupted across unclean crash replay");
    }
    // 2. Verify pre-existing volume data and ADS remain intact.
    if read_all("\\??\\C:\\HELLO.TXT", 1024)? != b"NK reads NTFS\r\n" {
        return Err("HELLO.TXT damaged after unclean crash replay");
    }
    if read_all("\\??\\C:\\HELLO.TXT:stream1", 1024)? != b"NK NTFS ADS payload\r\n" {
        return Err("HELLO.TXT:stream1 ADS damaged after unclean crash replay");
    }
    // 3. Perform a post-recovery write to prove the volume is writable and
    //    healthy after $LogFile replay, then cleanly flush and dismount C:.
    let rec_req = OpenRequest {
        desired_access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        share_access: SHARE_ALL,
        disposition: FILE_OVERWRITE_IF,
        create_options: FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ..OpenRequest::new("\\??\\C:\\RECOVERED.TXT")
    };
    let (rh, _) = file::open(&rec_req).map_err(|_| "create RECOVERED.TXT failed")?;
    let rw =
        file::write_at(rh, 0, CRASH_RECOVERED_PAYLOAD).map_err(|_| "write RECOVERED.TXT failed")?;
    if rw.status != STATUS_SUCCESS {
        file::close(rh);
        return Err("write RECOVERED.TXT returned error");
    }
    let rfl = file::flush(rh).map_err(|_| "flush RECOVERED.TXT failed");
    file::close(rh);
    if !nt_success(rfl?.status) {
        return Err("flush RECOVERED.TXT returned error");
    }
    lock_and_dismount_c()?;
    Ok(())
}

fn run_crash_seed(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::loader::boot_file("ntfs.sys").is_none() {
        r.skip_rest(format_args!("module ntfs.sys not provided"));
        return;
    }
    if let Err(why) = load_check() {
        r.fail("ntfs.crash_seed", format_args!("{why}"));
        return;
    }
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("ntfs.crash_seed", format_args!("{why}"));
        return;
    }
    r.check("ntfs.crash_seed", crash_seed_proof);
}

fn run_crash_replay(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::loader::boot_file("ntfs.sys").is_none() {
        r.skip_rest(format_args!("module ntfs.sys not provided"));
        return;
    }
    if let Err(why) = load_check() {
        r.fail("ntfs.crash_replay", format_args!("{why}"));
        return;
    }
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("ntfs.crash_replay", format_args!("{why}"));
        return;
    }
    r.check("ntfs.crash_replay", crash_replay_proof);
}
