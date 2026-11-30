//! Microsoft's FAT file system on the volume `mountmgr.sys` names `C:`:
//! `fastfat.sys` starts as a boot driver, and the first open of a file
//! on the volume mounts it there; files the host wrote
//! (`tools/fatdisk.py`) read back as written.

use crate::io::file::{self, OpenRequest};
use crate::test::{Group, Report};
use alloc::vec;
use nk_bootinfo::BootInfo;
use nk_disk::pattern::{self, ORIGINAL, SECTOR};
use nk_ntabi::status::*;

pub static GROUP: Group = Group {
    names: &["fat.load", "fat.read"],
    run,
    manual: true,
};

/// Writing, a scenario of its own: the read-only one proves a mount
/// changes nothing.
pub static WRITE: Group = Group {
    names: &["fat.write"],
    run: run_write,
    manual: true,
};

/// Writing left to the lazy writer: a scenario of its own, its image
/// checked for what only the lazy writer and the shutdown flush write.
pub static LAZY: Group = Group {
    names: &["fat.lazy"],
    run: run_lazy,
    manual: true,
};

/// `fastfat.sys` booted alongside `pcw.sys`, `cng.sys` and `ksecdd.sys`,
/// as on Windows: its reinitialisation routine initialises EFS
/// (`\EFSInitEvent`) and it mounts and reads `C:`.
pub static EFS: Group = Group {
    names: &["fat.efs"],
    run: run_efs,
    manual: true,
};

/// Disk-backed paging file (`NtCreatePagingFile`) over live `fastfat.sys`,
/// proving anonymous private page swap-out, RAM reclamation, demand swap-in,
/// and `FsRtlIsPagingFile`.
pub static PAGEFILE: Group = Group {
    names: &["fat.pagefile"],
    run: run_pagefile,
    manual: true,
};

/// This file's test groups, in the order they run.
pub static GROUPS: &[&Group] = &[&GROUP, &WRITE, &LAZY, &EFS, &PAGEFILE];

/// `GENERIC_READ | SYNCHRONIZE`.
const READ: u32 = 0x8010_0000;
/// `FILE_SHARE_READ | FILE_SHARE_WRITE`.
const SHARE_READ_WRITE: u32 = 0x3;

/// What `fat.write` leaves on the volume, which `tools/fatdisk.py`
/// checks after the boot (`fat-written`): `NKWRITE.BIN` written from
/// `WRITE_FROM` to `WRITE_TO` with [`written`]'s bytes over a hole of
/// zeros, `OVERWRITE` bytes of 0xEE at `OVERWRITE_AT`, cut to `CUT_TO`;
/// `EMPTY.TXT` renamed `RENAMED.TXT`; `HELLO.TXT` deleted.
const WRITE_FROM: usize = 192 * 1024;
const WRITE_TO: usize = 392 * 1024;
const OVERWRITE_AT: usize = 300 * 1024;
const OVERWRITE: usize = 1024;
const CUT_TO: usize = 350 * 1024;

/// The byte `fat.write` writes at offset `at` of `NKWRITE.BIN`.
fn written(at: usize) -> u8 {
    ((at * 7 + 3) % 251) as u8
}

/// `NKWRITE.BIN` as `fat.write` leaves it.
fn expected_written() -> alloc::vec::Vec<u8> {
    (0..CUT_TO)
        .map(|at| match at {
            _ if at < WRITE_FROM => 0,
            _ if (OVERWRITE_AT..OVERWRITE_AT + OVERWRITE).contains(&at) => 0xEE,
            _ => written(at),
        })
        .collect()
}

/// `fastfat.sys` started and made its control devices.
fn load() -> Result<(), &'static str> {
    if !crate::io::service::running("fastfat") {
        return Err("fastfat.sys was not started");
    }
    for name in ["\\Fat", "\\FatCdrom"] {
        let wide: alloc::vec::Vec<u16> = name.encode_utf16().collect();
        if !crate::ob::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty()) {
            return Err("fastfat.sys's control devices are not there");
        }
    }
    Ok(())
}

/// The bytes of the file `name` on `C:`, at most `room` of them.
fn contents(name: &str, room: usize) -> Result<alloc::vec::Vec<u8>, &'static str> {
    let request = OpenRequest {
        desired_access: READ,
        share_access: SHARE_READ_WRITE,
        ..OpenRequest::new(name)
    };
    let (handle, _) = file::open(&request).map_err(|status| {
        kprintln!("fat: opening {name}: {status:#x}");
        "a file on C: could not be opened"
    })?;
    let mut buffer = vec![0u8; room];
    let read = file::read_at(handle, 0, &mut buffer);
    file::close(handle);
    let read = read.map_err(|_| "a file on C: could not be read")?;
    match read.status {
        STATUS_SUCCESS => buffer.truncate(read.information),
        STATUS_END_OF_FILE => buffer.clear(),
        status => {
            kprintln!("fat: reading {name}: {status:#x}");
            return Err("reading a file on C: failed");
        }
    }
    Ok(buffer)
}

/// The host's files, read through `C:`: the first open mounts
/// `fastfat.sys` on the volume.
pub(super) fn read() -> Result<(), &'static str> {
    super::volumes::arrives("\\GLOBAL??\\C:")?;
    let length = 3 * SECTOR + 100;
    let mut expected = vec![0u8; length.next_multiple_of(SECTOR)];
    pattern::fill(&mut expected, 0, ORIGINAL);
    expected.truncate(length);
    let checks: [(&str, &[u8]); 4] = [
        ("\\??\\C:\\PATTERN.BIN", &expected),
        ("\\??\\C:\\DIR1\\NESTED.TXT", b"nested\r\n"),
        (
            "\\??\\C:\\Long File Name.txt",
            b"a name longer than 8.3\r\n",
        ),
        ("\\??\\C:\\EMPTY.TXT", b""),
    ];
    for (name, want) in checks {
        let got = contents(name, 4 * SECTOR)?;
        if got != want {
            kprintln!(
                "fat: {name}: {} bytes, not the {} written",
                got.len(),
                want.len()
            );
            return Err("a file on C: does not hold what the host wrote");
        }
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::ldr::boot_file("fastfat.sys").is_none() {
        r.skip_rest(format_args!("module fastfat.sys not provided"));
        return;
    }
    r.check("fat.load", load);
    r.check("fat.read", read);
}

fn run_write(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::ldr::boot_file("fastfat.sys").is_none() {
        r.skip_rest(format_args!("module fastfat.sys not provided"));
        return;
    }
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("fat.write", format_args!("{why}"));
        return;
    }
    r.check("fat.write", write);
}

/// `FILE_CREATE`.
const FILE_CREATE: u32 = 2;
/// `GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE`.
const READ_WRITE_DELETE: u32 = 0xC011_0000;
/// File information classes.
const FILE_STANDARD_INFORMATION: u32 = 5;
const FILE_RENAME_INFORMATION: u32 = 10;
const FILE_DISPOSITION_INFORMATION: u32 = 13;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;

/// Open the file `name` on `C:` for reading, writing and deleting,
/// making it with `disposition`.
fn open_rw(name: &str, disposition: u32) -> Result<u64, &'static str> {
    let request = OpenRequest {
        desired_access: READ_WRITE_DELETE,
        share_access: SHARE_READ_WRITE,
        disposition,
        ..OpenRequest::new(name)
    };
    file::open(&request)
        .map(|(handle, _)| handle)
        .map_err(|status| {
            kprintln!("fat: opening {name}: {status:#x}");
            "a file on C: could not be opened for writing"
        })
}

/// A request on a file that must succeed.
fn must(what: &str, result: Result<file::IoResult, file::IoError>) -> Result<(), &'static str> {
    match result {
        Ok(r) if r.status == STATUS_SUCCESS => Ok(()),
        Ok(r) => {
            kprintln!("fat: {what}: {:#x}", r.status);
            Err("a request on a file on C: failed")
        }
        Err(_) => {
            kprintln!("fat: {what}: refused");
            Err("a request on a file on C: was refused")
        }
    }
}

/// Write through `fastfat.sys`: a new file written across two of the
/// cache manager's views over a hole, part of it written again, cut
/// short and flushed; a file renamed; a file deleted. The new file reads
/// back as written; the host checks the image after the boot.
pub(super) fn write() -> Result<(), &'static str> {
    let handle = open_rw("\\??\\C:\\NKWRITE.BIN", FILE_CREATE)?;
    let result = (|| {
        let data: alloc::vec::Vec<u8> = (WRITE_FROM..WRITE_TO).map(written).collect();
        must("write", file::write_at(handle, WRITE_FROM as i64, &data))?;
        must(
            "overwrite",
            file::write_at(handle, OVERWRITE_AT as i64, &[0xEE; OVERWRITE]),
        )?;
        must(
            "end of file",
            file::set_information(
                handle,
                FILE_END_OF_FILE_INFORMATION,
                &(CUT_TO as i64).to_le_bytes(),
            ),
        )?;
        must("flush", file::flush(handle))?;
        // FILE_STANDARD_INFORMATION: allocation size, end of file, links,
        // delete pending, directory.
        let mut standard = [0u8; 24];
        must(
            "size",
            file::query_information(handle, FILE_STANDARD_INFORMATION, &mut standard),
        )?;
        let end = i64::from_le_bytes(standard[8..16].try_into().unwrap_or_default());
        if end != CUT_TO as i64 {
            kprintln!("fat: NKWRITE.BIN's end of file is {end}");
            return Err("the new file's size is not where it was cut");
        }
        let mut back = vec![0u8; CUT_TO + SECTOR];
        let read =
            file::read_at(handle, 0, &mut back).map_err(|_| "the new file could not be read")?;
        if read.status != STATUS_SUCCESS || read.information != CUT_TO {
            kprintln!(
                "fat: reading NKWRITE.BIN: {:#x}, {} bytes",
                read.status,
                read.information
            );
            return Err("the new file did not read back at its length");
        }
        back.truncate(CUT_TO);
        if back != expected_written() {
            let at = back
                .iter()
                .zip(expected_written())
                .position(|(a, b)| *a != b);
            kprintln!("fat: NKWRITE.BIN differs first at {at:?}");
            return Err("the new file does not read back as written");
        }
        Ok(())
    })();
    file::close(handle);
    result?;
    // Rename within the directory: the new name, no target directory.
    let renamed = open_rw("\\??\\C:\\EMPTY.TXT", 1)?;
    let name: alloc::vec::Vec<u16> = "RENAMED.TXT".encode_utf16().collect();
    let mut info = vec![0u8; 0x14 + name.len() * 2];
    info[0x10..0x14].copy_from_slice(&((name.len() * 2) as u32).to_le_bytes());
    for (i, unit) in name.iter().enumerate() {
        info[0x14 + 2 * i..0x16 + 2 * i].copy_from_slice(&unit.to_le_bytes());
    }
    let result = must(
        "rename",
        file::set_information(renamed, FILE_RENAME_INFORMATION, &info),
    );
    file::close(renamed);
    result?;
    let doomed = open_rw("\\??\\C:\\HELLO.TXT", 1)?;
    let result = must(
        "delete",
        file::set_information(doomed, FILE_DISPOSITION_INFORMATION, &[1]),
    );
    file::close(doomed);
    result
}

/// What `fat.lazy` leaves: `LAZY.BIN`, `LAZY_LENGTH` bytes of
/// [`written`]'s pattern, never flushed by the test.
const LAZY_LENGTH: usize = 100 * 1024;

fn run_lazy(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::ldr::boot_file("fastfat.sys").is_none() {
        r.skip_rest(format_args!("module fastfat.sys not provided"));
        return;
    }
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("fat.lazy", format_args!("{why}"));
        return;
    }
    r.check("fat.lazy", lazy);
}

/// A file written and closed with no flush: only the cache manager's
/// lazy writer, or its flush at shutdown, puts it on the disk, which
/// the host checks after the boot (`fat-lazy`).
fn lazy() -> Result<(), &'static str> {
    let handle = open_rw("\\??\\C:\\LAZY.BIN", FILE_CREATE)?;
    let data: alloc::vec::Vec<u8> = (0..LAZY_LENGTH).map(written).collect();
    let result = must("write", file::write_at(handle, 0, &data));
    file::close(handle);
    result
}

fn exists(name: &str) -> bool {
    let wide: alloc::vec::Vec<u16> = name.encode_utf16().collect();
    crate::ob::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty())
}

fn run_efs(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if [
        "fastfat.sys",
        "pcw.sys",
        "cng.sys",
        "ksecdd.sys",
        "msrpc.sys",
    ]
    .iter()
    .any(|file| crate::ldr::boot_file(file).is_none())
    {
        r.skip_rest(format_args!(
            "fastfat.sys or a driver it needs is not provided"
        ));
        return;
    }
    let running = crate::io::service::running("fastfat")
        && crate::io::service::running("CNG")
        && crate::io::service::running("KSecDD");
    let objects = exists("\\Fat")
        && exists("\\FatCdrom")
        && exists("\\Device\\CNG")
        && exists("\\Device\\KsecDD")
        && exists("\\EFSInitEvent");
    if !running || !objects {
        r.fail(
            "fat.efs",
            format_args!(
                "running {running}, objects {objects} (EFSInitEvent {})",
                exists("\\EFSInitEvent")
            ),
        );
        return;
    }
    r.check("fat.efs", read);
}

fn run_pagefile(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::ldr::boot_file("fastfat.sys").is_none() {
        r.skip_rest(format_args!("module fastfat.sys not provided"));
        return;
    }
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("fat.pagefile", format_args!("{why}"));
        return;
    }
    r.check("fat.pagefile", pagefile_proof);
}

/// Real disk-backed paging file proof on `fastfat.sys`:
/// 1. Activate `\??\C:\PAGEFILE.SYS` (8 MiB min, 16 MiB max) via `ZwCreatePagingFile`.
/// 2. Allocate 4 MiB (1024 pages) of user private memory, fill with per-page
///    64-bit patterns, swap all 1024 pages out to disk in 16-page clusters, and
///    verify physical frames were reclaimed.
/// 3. Demand-fault every page back from disk and verify every byte bit-for-bit.
/// 4. Modify 64 pages, swap out a second time, apply `PAGE_READONLY` to swapped
///    `UserSwPte::Pagefile` entries, fault back in and verify modified bytes.
/// 5. Free memory and tear down cleanly so `fsck.fat` finds the volume clean.
fn pagefile_proof() -> Result<(), &'static str> {
    use crate::mm;
    use crate::ps::process;
    use crate::svc::zw;
    use core::ffi::c_void;
    use nk_mm::protect::{MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READONLY, PAGE_READWRITE};
    use nk_ntabi::io::UNICODE_STRING;

    const PF_MIN: i64 = 8 * 1024 * 1024;
    const PF_MAX: i64 = 16 * 1024 * 1024;
    const TEST_PAGES: usize = 1024; // 4 MiB
    const TEST_BYTES: usize = TEST_PAGES * mm::PAGE_SIZE;

    let mut path_u16: alloc::vec::Vec<u16> = "\\??\\C:\\PAGEFILE.SYS".encode_utf16().collect();
    let ustr = UNICODE_STRING {
        Length: (path_u16.len() * 2) as u16,
        MaximumLength: (path_u16.len() * 2) as u16,
        Buffer: path_u16.as_mut_ptr(),
    };
    let min_sz = PF_MIN;
    let max_sz = PF_MAX;
    // SAFETY: valid kernel pointers for `ZwCreatePagingFile`.
    let st =
        unsafe { zw::ZwCreatePagingFile(&raw const ustr, &raw const min_sz, &raw const max_sz, 0) };
    if st != STATUS_SUCCESS {
        return Err("ZwCreatePagingFile(\\??\\C:\\PAGEFILE.SYS) failed");
    }
    if !mm::pagefile::has_pagefile() {
        return Err("pagefile manager reports no active pagefile");
    }
    if !mm::pagefile::verify_fsrtl_recognized() {
        return Err("FsRtlIsPagingFile / FsRtlIsSystemPagingFile returned 0 for active pagefile");
    }

    // SAFETY: `process::system()` is live forever.
    let proc_ref = unsafe { process::create_minimal(b"nkpf.exe", process::system(), false) }
        .map_err(|_| "create_minimal for pagefile proof failed")?;
    let proc = proc_ref.body();
    let mut apc_state = core::mem::MaybeUninit::<nk_ntabi::ke::KAPC_STATE>::zeroed();
    // SAFETY: `proc` is kept alive by `proc_ref`.
    unsafe { process::KeStackAttachProcess(proc.cast(), apc_state.as_mut_ptr()) };

    let res = (|| -> Result<(), &'static str> {
        let cur = (-1isize) as usize as *mut c_void;
        let mut base: *mut c_void = core::ptr::null_mut();
        let mut size: usize = TEST_BYTES;
        // SAFETY: attached to user process; kernel pointers to out params.
        let st = unsafe {
            zw::ZwAllocateVirtualMemory(
                cur,
                &raw mut base,
                0,
                &raw mut size,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if st != STATUS_SUCCESS || base.is_null() || size < TEST_BYTES {
            return Err("ZwAllocateVirtualMemory(4 MiB) failed");
        }

        // Fill all 1024 pages with deterministic per-page 64-bit patterns.
        let mut page_buf = vec![0u64; mm::PAGE_SIZE / 8];
        for p in 0..TEST_PAGES {
            for (w, slot) in page_buf.iter_mut().enumerate() {
                *slot = ((p as u64) << 32) ^ (w as u64) ^ 0xA55A_1337_0000_0000;
            }
            let dst = base.wrapping_byte_add(p * mm::PAGE_SIZE);
            let mut written = 0usize;
            // SAFETY: valid kernel buffer and user VA inside our process.
            let st_w = unsafe {
                zw::ZwWriteVirtualMemory(
                    cur,
                    dst,
                    page_buf.as_ptr().cast(),
                    mm::PAGE_SIZE,
                    &raw mut written,
                )
            };
            if st_w != STATUS_SUCCESS || written != mm::PAGE_SIZE {
                return Err("ZwWriteVirtualMemory fill failed");
            }
        }

        // SAFETY: `proc` is alive.
        let space =
            unsafe { process::address_space(proc) }.ok_or("user process has no address space")?;
        let free_before = mm::free_frame_count();
        let swapped = mm::trim::swap_out_space(space, TEST_PAGES, true);
        let free_after = mm::free_frame_count();
        let pf_stats = mm::pagefile::stats();
        let (out_cnt, _) = mm::pagefile::swap_counts();
        if swapped != TEST_PAGES
            || pf_stats.used_pages != TEST_PAGES as u64
            || out_cnt < TEST_PAGES as u64
        {
            return Err("swap_out_space did not swap all 1024 pages to pagefile");
        }
        if free_after < free_before + (TEST_PAGES as u64 / 2) {
            return Err("swap_out_space did not reclaim physical frames");
        }

        // Demand swap-in all 1024 pages and verify every word bit-for-bit.
        let mut read_buf = vec![0u64; mm::PAGE_SIZE / 8];
        for p in 0..TEST_PAGES {
            let src = base.wrapping_byte_add(p * mm::PAGE_SIZE);
            let mut nread = 0usize;
            // SAFETY: valid kernel buffer and user VA.
            let st_r = unsafe {
                zw::ZwReadVirtualMemory(
                    cur,
                    src,
                    read_buf.as_mut_ptr().cast(),
                    mm::PAGE_SIZE,
                    &raw mut nread,
                )
            };
            if st_r != STATUS_SUCCESS || nread != mm::PAGE_SIZE {
                return Err("ZwReadVirtualMemory swap-in failed");
            }
            for (w, &got) in read_buf.iter().enumerate() {
                let expect = ((p as u64) << 32) ^ (w as u64) ^ 0xA55A_1337_0000_0000;
                if got != expect {
                    return Err("swapped-in page data mismatch");
                }
            }
        }
        let (_, in_cnt) = mm::pagefile::swap_counts();
        if in_cnt < TEST_PAGES as u64 || mm::pagefile::stats().used_pages != 0 {
            return Err("swap-in did not release all pagefile slots");
        }

        // Round 2: modify 64 pages, swap out, protect swapped PTEs to PAGE_READONLY,
        // and verify modified contents fault back cleanly.
        for p in 0..64usize {
            let marker = 0xCAFE_BABE_0000_0000u64 | (p as u64);
            let dst = base.wrapping_byte_add(p * mm::PAGE_SIZE);
            let mut written = 0usize;
            // SAFETY: valid pointers.
            let _ = unsafe {
                zw::ZwWriteVirtualMemory(cur, dst, (&raw const marker).cast(), 8, &raw mut written)
            };
        }
        let swapped2 = mm::trim::swap_out_space(space, 64, true);
        if swapped2 < 64 {
            return Err("second swap_out_space swapped fewer than 64 pages");
        }
        let mut pb = base;
        let mut ps = 64 * mm::PAGE_SIZE;
        let mut old_p = 0u32;
        // SAFETY: valid pointers.
        let st_p = unsafe {
            zw::ZwProtectVirtualMemory(cur, &raw mut pb, &raw mut ps, PAGE_READONLY, &raw mut old_p)
        };
        if st_p != STATUS_SUCCESS || old_p != PAGE_READWRITE {
            return Err("ZwProtectVirtualMemory on swapped Pagefile PTEs failed");
        }
        for p in 0..64usize {
            let mut got = 0u64;
            let mut nread = 0usize;
            let src = base.wrapping_byte_add(p * mm::PAGE_SIZE);
            // SAFETY: valid pointers.
            let st_r = unsafe {
                zw::ZwReadVirtualMemory(cur, src, (&raw mut got).cast(), 8, &raw mut nread)
            };
            let expect = 0xCAFE_BABE_0000_0000u64 | (p as u64);
            if st_r != STATUS_SUCCESS || nread != 8 || got != expect {
                return Err("round-2 swapped-in marker mismatch");
            }
        }

        let mut fsize = 0usize;
        // SAFETY: release entire private VAD.
        let st_f =
            unsafe { zw::ZwFreeVirtualMemory(cur, &raw mut base, &raw mut fsize, MEM_RELEASE) };
        if st_f != STATUS_SUCCESS {
            return Err("ZwFreeVirtualMemory after swap proof failed");
        }
        Ok(())
    })();

    // SAFETY: balanced with `KeStackAttachProcess`.
    unsafe { process::KeUnstackDetachProcess(apc_state.as_mut_ptr()) };
    drop(proc_ref);
    mm::pagefile::close_idle_pagefiles();
    if res.is_ok() && mm::pagefile::stats().count != 0 {
        return Err("pagefile did not close cleanly after all swap slots were freed");
    }
    res
}
