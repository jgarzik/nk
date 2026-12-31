//! Live unmodified `ramdisk.sys` and `wimmount.sys` (with `fltmgr.sys` and
//! `fastfat.sys`) verification.

use crate::io::file::{self, OpenRequest};
use crate::lib::bootinfo::BootInfo;
use crate::object::handle;
use crate::rtl::exports::_wcsupr;
use crate::test::{Group, Report};
use alloc::vec::Vec;
use nk_ntabi::io::{FILE_OPEN, FILE_READ_DATA};
use nk_ntabi::status::STATUS_SUCCESS;

pub(super) static GROUP: Group = Group {
    names: &["ramdisk.load"],
    run,
    manual: true,
};

fn exists(name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().collect();
    crate::object::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty())
}

fn ramdisk_and_wim() -> Result<(), &'static str> {
    // 1. Verify `_wcsupr` directly (the CRT export required by `ramdisk.sys`).
    // SAFETY: local NUL-terminated UTF-16 buffer.
    unsafe {
        if !_wcsupr(core::ptr::null_mut()).is_null() {
            return Err("_wcsupr(null) did not return null");
        }
        let mut buf: Vec<u16> = "rAmdisk0\u{00E9}\0".encode_utf16().collect();
        let want: Vec<u16> = "RAMDISK0\u{00E9}\0".encode_utf16().collect();
        let ret = _wcsupr(buf.as_mut_ptr());
        if ret != buf.as_mut_ptr() || buf != want {
            return Err("_wcsupr produced wrong output");
        }
    }

    // 2. Verify unmodified `ramdisk.sys`, `fltmgr.sys`, and `wimmount.sys`
    //    loaded and initialized cleanly as boot drivers.
    for svc in ["Ramdisk", "FltMgr", "WimMount"] {
        if !crate::io::service::running(svc) {
            kprintln!("ramdisk: service {svc} is not running");
            return Err("expected boot driver service did not start");
        }
    }

    // 3. Open `\Device\Ramdisk` (created by `ramdisk.sys` PnP/bus init), verify
    //    invalid empty input is rejected, then issue a real `FSCTL_CREATE_RAM_DISK`
    //    (`DiskType = 5` memory block, 512 KiB), settle PnP, open the resulting
    //    `\Device\Ramdisk{GUID}` PDO, query its geometry, and prove sector write/read.
    if !exists("\\Device\\Ramdisk") {
        kprintln!("ramdisk: \\Device\\Ramdisk device object not found");
        return Err("ramdisk.sys did not create \\Device\\Ramdisk");
    }
    let ram_h = file::open(&OpenRequest::new("\\Device\\Ramdisk"))
        .map(|(h, _)| h)
        .map_err(|st| {
            kprintln!("ramdisk: open \\Device\\Ramdisk failed: {st:#x}");
            "failed to open \\Device\\Ramdisk"
        })?;
    let mut out = [0u8; 64];
    let ioctl_res = file::device_control(ram_h, 0x0024_0000, &[], &mut out);
    // An empty FSCTL_CREATE_RAM_DISK buffer must be rejected cleanly by
    // `ramdisk.sys` (proving live DeviceControl dispatch, not a no-op stub).
    if matches!(ioctl_res, Ok(r) if r.status == STATUS_SUCCESS) {
        handle::close(ram_h);
        return Err("empty FSCTL_CREATE_RAM_DISK unexpectedly succeeded");
    }

    // Build `RAMDISK_CREATE_INPUT` (0x40 bytes):
    // +0x00 Version = 0x40
    // +0x04 DiskGuid = {11223344-5566-7788-99aa-bbccddeeff00}
    // +0x14 DiskType = 5 (RAMDISK_TYPE_MEMORY_BLOCK)
    // +0x18 Options = 0x02 (Fixed)
    // +0x20 DiskLength = 512 KiB
    let mut create_in = [0u8; 0x40];
    create_in[0x00..0x04].copy_from_slice(&0x40u32.to_le_bytes());
    create_in[0x04..0x08].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    create_in[0x08..0x0A].copy_from_slice(&0x5566u16.to_le_bytes());
    create_in[0x0A..0x0C].copy_from_slice(&0x7788u16.to_le_bytes());
    create_in[0x0C..0x14].copy_from_slice(&[0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00]);
    create_in[0x14..0x18].copy_from_slice(&5u32.to_le_bytes());
    create_in[0x18..0x1C].copy_from_slice(&0x02u32.to_le_bytes());
    create_in[0x20..0x28].copy_from_slice(&(512 * 1024u64).to_le_bytes());
    let create_res = file::device_control(ram_h, 0x0024_0000, &create_in, &mut out);
    handle::close(ram_h);
    let create_ok = match create_res {
        Ok(r) if r.status == STATUS_SUCCESS => true,
        other => {
            kprintln!("ramdisk: FSCTL_CREATE_RAM_DISK(MEMORY_BLOCK) result: {other:?}");
            false
        }
    };
    if !create_ok {
        return Err("FSCTL_CREATE_RAM_DISK(MEMORY_BLOCK) failed");
    }

    // Settle PnP bus relations so `ramdisk.sys` starts the `Ramdisk\RamVolume\*`
    // PDO and exposes `\GLOBAL??\Ramdisk287454020` (where `287454020 == 0x11223344`).
    crate::pnp::settle();
    let ram_dev = "\\GLOBAL??\\Ramdisk287454020";
    let deadline = crate::kcore::time::interrupt_time() + 50_000_000;
    while !exists(ram_dev) && crate::kcore::time::interrupt_time() < deadline {
        crate::pnp::settle();
        crate::kcore::thread::yield_now();
        crate::kcore::time::stall(20_000);
    }
    if !exists(ram_dev) {
        return Err("ramdisk.sys did not expose \\GLOBAL??\\Ramdisk287454020");
    }
    let rw_req = OpenRequest {
        name: ram_dev,
        desired_access: FILE_READ_DATA | nk_ntabi::io::FILE_WRITE_DATA,
        share_access: 3,
        disposition: FILE_OPEN,
        ..OpenRequest::new(ram_dev)
    };
    let (dev_h, _) = file::open(&rw_req).map_err(|st| {
        kprintln!("ramdisk: open {ram_dev} failed: {st:#x}");
        "failed to open created ramdisk PDO"
    })?;
    let mut geom = [0u8; 24];
    let gres = file::device_control(
        dev_h,
        0x0007_0000, /* IOCTL_DISK_GET_DRIVE_GEOMETRY */
        &[],
        &mut geom,
    );
    let bps = match gres {
        Ok(r) if r.status == STATUS_SUCCESS && r.information >= 24 => {
            u32::from_le_bytes([geom[20], geom[21], geom[22], geom[23]])
        }
        other => {
            kprintln!("ramdisk: IOCTL_DISK_GET_DRIVE_GEOMETRY failed: {other:?}");
            handle::close(dev_h);
            return Err("ramdisk PDO geometry query failed");
        }
    };
    if bps != 512 {
        handle::close(dev_h);
        return Err("ramdisk PDO reported unexpected sector size");
    }
    // Build a valid 512 KiB (1024-sector) FAT12 volume image containing
    // `RAMHELLO.TXT`, write its metadata + data clusters directly to the live
    // ramdisk, verify sector 0 round-trips, then lock & dismount RAW so
    // `fastfat.sys` + `fltmgr.sys` + `wimmount.sys` mount the volume live.
    const PAYLOAD: &[u8] = b"NK live ramdisk FAT12 mount ok!\n";
    let mut fat_head = alloc::vec![0u8; 22 * 512];
    // Sector 0: FAT12 BPB (1024 sectors * 512 B = 512 KiB, 1 sec/cluster,
    // 1 reserved sector, 2 FATs * 3 sectors, 224 root entries = 14 sectors,
    // data area starts at sector 21 = cluster 2).
    {
        let bpb = &mut fat_head[0..512];
        bpb[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        bpb[3..11].copy_from_slice(b"NKRAMDSK");
        bpb[11..13].copy_from_slice(&512u16.to_le_bytes()); // BytesPerSector
        bpb[13] = 1; // SectorsPerCluster
        bpb[14..16].copy_from_slice(&1u16.to_le_bytes()); // ReservedSectors
        bpb[16] = 2; // NumFATs
        bpb[17..19].copy_from_slice(&224u16.to_le_bytes()); // RootEntries
        bpb[19..21].copy_from_slice(&1024u16.to_le_bytes()); // TotalSectors16
        bpb[21] = 0xF8; // Media descriptor (fixed)
        bpb[22..24].copy_from_slice(&3u16.to_le_bytes()); // SectorsPerFAT
        bpb[24..26].copy_from_slice(&32u16.to_le_bytes()); // SectorsPerTrack
        bpb[26..28].copy_from_slice(&2u16.to_le_bytes()); // NumHeads
        bpb[36] = 0x80; // DriveNumber
        bpb[38] = 0x29; // BootSignature
        bpb[39..43].copy_from_slice(&0x1122_3344u32.to_le_bytes()); // VolumeID
        bpb[43..54].copy_from_slice(b"NKRAMDISK  "); // VolumeLabel
        bpb[54..62].copy_from_slice(b"FAT12   "); // FSType
        bpb[510] = 0x55;
        bpb[511] = 0xAA;
    }
    // FAT #1 (sector 1) and FAT #2 (sector 4): media entry + EOC for cluster 2.
    for fat_sec in [1usize, 4] {
        let f = &mut fat_head[fat_sec * 512..fat_sec * 512 + 6];
        // Cluster 0 = 0xFF8, cluster 1 = 0xFFF, cluster 2 = 0xFFF (EOC).
        f[0] = 0xF8;
        f[1] = 0xFF;
        f[2] = 0xFF;
        f[3] = 0xFF;
        f[4] = 0x0F;
    }
    // Root directory (sector 7): 8.3 entry for `RAMHELLO.TXT` -> cluster 2.
    {
        let dir = &mut fat_head[7 * 512..7 * 512 + 32];
        dir[0..11].copy_from_slice(b"RAMHELLOTXT");
        dir[11] = 0x20; // FILE_ATTRIBUTE_ARCHIVE
        dir[26..28].copy_from_slice(&2u16.to_le_bytes()); // FirstClusterLo
        dir[28..32].copy_from_slice(&(PAYLOAD.len() as u32).to_le_bytes());
    }
    // Data cluster 2 (sector 21): payload bytes.
    fat_head[21 * 512..21 * 512 + PAYLOAD.len()].copy_from_slice(PAYLOAD);

    let wres = file::write_at(dev_h, 0, &fat_head);
    let mut sector_in = [0u8; 512];
    let rres = file::read_at(dev_h, 0, &mut sector_in);
    let lock_res = file::fs_control(
        dev_h,
        0x0009_0018, /* FSCTL_LOCK_VOLUME */
        &[],
        &mut [],
    );
    let dismount_res = file::fs_control(
        dev_h,
        0x0009_0020, /* FSCTL_DISMOUNT_VOLUME */
        &[],
        &mut [],
    );
    handle::close(dev_h);
    match (wres, rres) {
        (Ok(w), Ok(r))
            if w.status == STATUS_SUCCESS
                && w.information == fat_head.len()
                && r.status == STATUS_SUCCESS
                && r.information == 512
                && sector_in == fat_head[..512] => {}
        other => {
            kprintln!("ramdisk: FAT12 image write/read mismatch: {other:?}");
            return Err("ramdisk PDO FAT12 write/read failed");
        }
    }
    if !matches!(lock_res, Ok(r) if r.status == STATUS_SUCCESS)
        || !matches!(dismount_res, Ok(r) if r.status == STATUS_SUCCESS)
    {
        kprintln!("ramdisk: lock/dismount failed: lock={lock_res:?} dismount={dismount_res:?}");
        return Err("ramdisk RAW lock/dismount failed");
    }

    // Open `RAMHELLO.TXT` on the newly mounted ramdisk volume through
    // unmodified `fastfat.sys` + `fltmgr.sys` + `wimmount.sys` + `ramdisk.sys`.
    let ram_file_req = OpenRequest {
        name: "\\GLOBAL??\\Ramdisk287454020\\RAMHELLO.TXT",
        desired_access: FILE_READ_DATA,
        share_access: 3,
        disposition: FILE_OPEN,
        ..OpenRequest::new("\\GLOBAL??\\Ramdisk287454020\\RAMHELLO.TXT")
    };
    let (rfh, _) = file::open(&ram_file_req).map_err(|st| {
        kprintln!("ramdisk: open mounted ramdisk RAMHELLO.TXT failed: {st:#x}");
        "failed to open RAMHELLO.TXT on mounted ramdisk volume"
    })?;
    let mut ram_buf = [0u8; 64];
    let ram_read = file::read(rfh, &mut ram_buf);
    handle::close(rfh);
    match ram_read {
        Ok(r)
            if r.status == STATUS_SUCCESS
                && r.information == PAYLOAD.len()
                && &ram_buf[..PAYLOAD.len()] == PAYLOAD => {}
        other => {
            kprintln!("ramdisk: mounted ramdisk RAMHELLO.TXT read failed: {other:?}");
            return Err("mounted ramdisk RAMHELLO.TXT read mismatch");
        }
    }

    // 4. Verify `wimmount.sys` registered its Filter Manager communication
    //    port (`\PFPort`) in the object namespace and that `fltmgr.sys` +
    //    `wimmount.sys` filter live I/O to `C:` cleanly.
    if !exists("\\PFPort") {
        kprintln!("ramdisk: \\PFPort not found in object namespace");
        return Err("wimmount.sys did not create \\PFPort");
    }

    let req = OpenRequest {
        name: "\\??\\C:\\HELLO.TXT",
        desired_access: FILE_READ_DATA,
        share_access: 3, // FILE_SHARE_READ | FILE_SHARE_WRITE
        disposition: FILE_OPEN,
        ..OpenRequest::new("\\??\\C:\\HELLO.TXT")
    };
    let (fh, _) = file::open(&req).map_err(|st| {
        kprintln!("ramdisk: open C:\\HELLO.TXT under wimmount+fltmgr failed: {st:#x}");
        "failed to open C:\\HELLO.TXT under wimmount.sys + fltmgr.sys"
    })?;
    let mut buf = alloc::vec![0u8; 64];
    let read_res = file::read(fh, &mut buf);
    handle::close(fh);
    let read_res = read_res.map_err(|st| {
        kprintln!("ramdisk: read C:\\HELLO.TXT failed: {st:?}");
        "failed to read C:\\HELLO.TXT under wimmount.sys + fltmgr.sys"
    })?;
    if read_res.status != STATUS_SUCCESS || read_res.information == 0 {
        return Err("empty or failed read from C:\\HELLO.TXT under wimmount.sys + fltmgr.sys");
    }
    Ok(())
}

fn run(r: &mut Report, _boot: &BootInfo) {
    crate::test::keeps_what_it_started();
    for drv in ["ramdisk.sys", "fltmgr.sys", "wimmount.sys", "fastfat.sys"] {
        if crate::loader::boot_file(drv).is_none() {
            r.skip_rest(format_args!("module {drv} not provided"));
            return;
        }
    }
    r.check("ramdisk.load", ramdisk_and_wim);
}

pub(super) static GROUPS: &[&Group] = &[&GROUP];
