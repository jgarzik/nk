//! Live unmodified `ramdisk.sys` and `wimmount.sys` (with `fltmgr.sys` and
//! `fastfat.sys`) verification.

use crate::io::file::{self, OpenRequest};
use crate::ob::handle;
use crate::rtl::crt::_wcsupr;
use crate::test::{Group, Report};
use alloc::vec::Vec;
use nk_bootinfo::BootInfo;
use nk_ntabi::io::{FILE_OPEN, FILE_READ_DATA};
use nk_ntabi::status::STATUS_SUCCESS;

pub static GROUP: Group = Group {
    names: &["ramdisk.load"],
    run,
    manual: true,
};

fn exists(name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().collect();
    crate::ob::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty())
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

    // 3. Open `\Device\Ramdisk` (created by `ramdisk.sys` PnP/bus init) and
    //    verify live IRP_MJ_CREATE + IRP_MJ_DEVICE_CONTROL + IRP_MJ_CLOSE handling.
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
    handle::close(ram_h);
    // An empty FSCTL_CREATE_RAM_DISK buffer must be rejected cleanly by
    // `ramdisk.sys` (proving live DeviceControl dispatch, not a no-op stub).
    if matches!(ioctl_res, Ok(r) if r.status == STATUS_SUCCESS) {
        return Err("empty FSCTL_CREATE_RAM_DISK unexpectedly succeeded");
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
        if crate::ldr::boot_file(drv).is_none() {
            r.skip_rest(format_args!("module {drv} not provided"));
            return;
        }
    }
    r.check("ramdisk.load", ramdisk_and_wim);
}

pub static GROUPS: &[&Group] = &[&GROUP];
