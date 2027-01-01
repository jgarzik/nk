//! Microsoft's FAT file system on the volume `mountmgr.sys` names `C:`:
//! `fastfat.sys` starts as a boot driver, and the first open of a file
//! on the volume mounts it there; files the host wrote
//! (`tools/fatdisk.py`) read back as written.

use crate::io::file::{self, OpenRequest};
use crate::lib::bootinfo::BootInfo;
use crate::lib::disk::pattern::{self, ORIGINAL, SECTOR};
use crate::test::{Group, Report};
use alloc::vec;
use nk_ntabi::status::*;

pub(super) static GROUP: Group = Group {
    names: &["fat.load", "fat.read"],
    run,
    manual: true,
};

/// Writing, a scenario of its own: the read-only one proves a mount
/// changes nothing.
pub(super) static WRITE: Group = Group {
    names: &["fat.write", "fat.hive"],
    run: run_write,
    manual: true,
};

/// Writing left to the lazy writer: a scenario of its own, its image
/// checked for what only the lazy writer and the shutdown flush write.
pub(super) static LAZY: Group = Group {
    names: &["fat.lazy"],
    run: run_lazy,
    manual: true,
};

/// `fastfat.sys` booted alongside `pcw.sys`, `cng.sys` and `ksecdd.sys`,
/// as on Windows: its reinitialisation routine initialises EFS
/// (`\EFSInitEvent`) and it mounts and reads `C:`.
pub(super) static EFS: Group = Group {
    names: &["fat.efs"],
    run: run_efs,
    manual: true,
};

/// Disk-backed paging file (`NtCreatePagingFile`) over live `fastfat.sys`,
/// proving anonymous private page swap-out, RAM reclamation, demand swap-in,
/// and `FsRtlIsPagingFile`.
pub(super) static PAGEFILE: Group = Group {
    names: &["fat.pagefile"],
    run: run_pagefile,
    manual: true,
};

/// Live FsRtl integration proof over unmodified `fastfat.sys`: real oplock
/// grant/break/ack, directory change notification (`NtNotifyChangeDirectoryFile`),
/// blocking byte-range lock wait + unlock wakeup, stack-overflow worker threads,
/// and `KeAllocateCalloutStackEx` + >32 KiB callout stack expansion.
pub(super) static FSRTL: Group = Group {
    names: &["fat.fsrtl"],
    run: run_fsrtl,
    manual: true,
};

/// Live `fs_rec.sys` proof: `fs_rec.sys` starts at boot with `Fastfat`
/// demand-start (`Start = 3`). First open of `C:\hello.txt` triggers
/// `STATUS_FS_DRIVER_REQUIRED` -> `IRP_MN_LOAD_FILE_SYSTEM` -> `ZwLoadDriver`
/// for `Fastfat`, mounting `C:` and reading `hello.txt`.
pub(super) static FSREC: Group = Group {
    names: &["fat.fsrec"],
    run: run_fsrec,
    manual: true,
};

/// Live CLFS + KTM proof: boots unmodified Microsoft `clfs.sys`, `fltmgr.sys`,
/// and `fastfat.sys`, verifies `clfs.sys` initialized, and exercises real KTM
/// 2PC commit, vote-abort rollback, RM callbacks, and polling notifications.
pub(super) static CLFS_KTM: Group = Group {
    names: &["fat.clfs_ktm"],
    run: run_clfs_ktm,
    manual: true,
};

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[
    &GROUP, &WRITE, &LAZY, &EFS, &PAGEFILE, &FSRTL, &FSREC, &CLFS_KTM,
];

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
        if !crate::object::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty()) {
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
    if crate::loader::boot_file("fastfat.sys").is_none() {
        r.skip_rest(format_args!("module fastfat.sys not provided"));
        return;
    }
    r.check("fat.load", load);
    r.check("fat.read", read);
}

fn run_write(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::loader::boot_file("fastfat.sys").is_none() {
        r.skip_rest(format_args!("module fastfat.sys not provided"));
        return;
    }
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("fat.write", format_args!("{why}"));
        return;
    }
    r.check("fat.write", write);
    r.check("fat.hive", hive);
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
    // Non-ACL filesystems (`fastfat.sys`) return `STATUS_SUCCESS` for both
    // `NtQuerySecurityObject` and `NtSetSecurityObject` on Windows 10 19045.2006.
    {
        const DACL_SECURITY_INFORMATION: u32 = 4;
        let (sd_h, _) = file::open(&OpenRequest {
            desired_access: 0x0016_0000, // SYNCHRONIZE | READ_CONTROL | WRITE_DAC
            share_access: SHARE_READ_WRITE,
            disposition: 1, // FILE_OPEN
            ..OpenRequest::new("\\??\\C:\\NKWRITE.BIN")
        })
        .map_err(|_| "opening NKWRITE.BIN for security check failed")?;
        let mut sd_buf = [0u8; 256];
        let mut sd_need = 0u32;
        // SAFETY: `sd_h` is a live kernel handle and stack buffers are writable.
        let qst = unsafe {
            crate::syscall::nt::NtQuerySecurityObject(
                nk_ntabi::ob::Handle::from_u64(sd_h),
                DACL_SECURITY_INFORMATION,
                sd_buf.as_mut_ptr().cast(),
                sd_buf.len() as u32,
                &raw mut sd_need,
            )
        };
        let dacl = crate::lib::security::sddl::parse("D:P(A;;FA;;;WD)")
            .map_err(|_| "failed to parse test DACL SDDL")?;
        // SAFETY: `sd_h` is a live kernel handle and `dacl` is a valid self-relative SD.
        let sst = unsafe {
            crate::syscall::nt::NtSetSecurityObject(
                nk_ntabi::ob::Handle::from_u64(sd_h),
                DACL_SECURITY_INFORMATION,
                dacl.as_ptr().cast_mut().cast(),
            )
        };
        file::close(sd_h);
        if qst != STATUS_SUCCESS || sst != STATUS_SUCCESS {
            kprintln!("fat: security on NKWRITE.BIN: query={qst:#x} set={sst:#x}");
            return Err("Nt{Query,Set}SecurityObject on FAT file did not succeed");
        }
    }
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

/// A hive loaded by way of a link stays with the file the link led to: what
/// is flushed goes there although the link leads elsewhere by then, and
/// nobody can take the file away from under it.
fn hive() -> Result<(), &'static str> {
    use super::dos_devices::{Handles, expect, link, named};
    use crate::syscall::nt;
    use nk_ntabi::ob::{Handle, OBJ_CASE_INSENSITIVE};
    const KEY: &str = "\\Registry\\Machine\\NkHive";
    const FILE: &str = "\\??\\NkHive\\NKHIVE.DAT";
    // FILE_DIRECTORY_FILE and FILE_NON_DIRECTORY_FILE, for synchronous I/O.
    const DIRECTORY: u32 = 0x21;
    const FILE_NON_DIRECTORY: u32 = 0x60;
    let wide = |text: &str| -> alloc::vec::Vec<u16> { text.encode_utf16().collect() };
    let image = {
        let mut hive = crate::lib::registry::Hive::new();
        let root = hive.root().map_err(|_| "no hive")?;
        crate::lib::registry::save::save(&hive, root, 1)
            .map_err(|_| "a hive could not be written")?
    };
    let directory = |name: &str| {
        let request = OpenRequest {
            desired_access: READ_WRITE_DELETE,
            share_access: SHARE_READ_WRITE,
            disposition: FILE_CREATE,
            create_options: DIRECTORY,
            ..OpenRequest::new(name)
        };
        file::open(&request)
            .map(|(handle, _)| file::close(handle))
            .map_err(|_| "a directory on C: could not be made")
    };
    let delete = |name: &str, create_options: u32| {
        let request = OpenRequest {
            create_options,
            desired_access: READ_WRITE_DELETE,
            share_access: SHARE_READ_WRITE,
            ..OpenRequest::new(name)
        };
        let (handle, _) = file::open(&request).map_err(|status| {
            kprintln!("fat: deleting {name}: {status:#x}");
            "a file on C: could not be deleted"
        })?;
        let deleted = must(
            "delete",
            file::set_information(handle, FILE_DISPOSITION_INFORMATION, &[1]),
        );
        file::close(handle);
        deleted
    };
    let there =
        |name: &str| file::open(&OpenRequest::new(name)).map(|(handle, _)| file::close(handle));
    let on = |name: &str, f: &mut dyn FnMut(*const nk_ntabi::ob::OBJECT_ATTRIBUTES) -> NTSTATUS| {
        named(Handle::NULL, name, OBJ_CASE_INSENSITIVE, |_, oa| f(oa))
            .err()
            .unwrap_or(STATUS_SUCCESS)
    };

    directory("\\??\\C:\\NKHIVEA")?;
    directory("\\??\\C:\\NKHIVEB")?;
    let file = open_rw("\\??\\C:\\NKHIVEA\\NKHIVE.DAT", FILE_CREATE)?;
    let made = must("write", file::write_at(file, 0, &image));
    file::close(file);
    made?;

    let mut held = Handles(alloc::vec::Vec::new());
    held.keep(link("\\??\\NkHive", "\\GLOBAL??\\C:\\NKHIVEA"))?;
    let loaded = on(KEY, &mut |key| {
        // SAFETY: the attributes outlive the calls.
        on(FILE, &mut |file| unsafe { nt::NtLoadKey(key, file) })
    });
    expect("NtLoadKey", loaded, STATUS_SUCCESS)?;
    drop(held);
    let result = (|| {
        let mut held = Handles(alloc::vec::Vec::new());
        held.keep(link("\\??\\NkHive", "\\GLOBAL??\\C:\\NKHIVEB"))?;
        let key = held.keep(named(
            Handle::NULL,
            KEY,
            OBJ_CASE_INSENSITIVE,
            // SAFETY: the handle and the attributes outlive the call.
            |handle, oa| unsafe { nt::NtOpenKey(handle, 0x000F_003F, oa) },
        ))?;
        let mut text = wide("NkValue");
        let name = nk_ntabi::io::UNICODE_STRING {
            Length: 14,
            MaximumLength: 14,
            Buffer: text.as_mut_ptr(),
        };
        let value = 7u32;
        // SAFETY: the name and the value outlive the call.
        let set =
            unsafe { nt::NtSetValueKey(key, &raw const name, 0, 4, (&raw const value).cast(), 4) };
        expect("NtSetValueKey", set, STATUS_SUCCESS)?;
        expect("NtFlushKey", nt::NtFlushKey(key), STATUS_SUCCESS)?;
        if there(FILE).is_ok() || there("\\??\\C:\\NKHIVEB\\NKHIVE.DAT.LOG1").is_ok() {
            return Err("a hive was flushed to where a link leads now");
        }
        let taken = file::open(&OpenRequest {
            desired_access: READ_WRITE_DELETE,
            share_access: SHARE_READ_WRITE,
            ..OpenRequest::new("\\??\\C:\\NKHIVEA\\NKHIVE.DAT")
        });
        match taken {
            Err(status) if status.as_raw() == STATUS_SHARING_VIOLATION => {}
            Err(status) => {
                kprintln!("fat: a mounted hive's file: {status:#x}");
                return Err("a mounted hive's file was refused for another reason");
            }
            Ok((handle, _)) => {
                file::close(handle);
                return Err("a mounted hive's file could be deleted");
            }
        }
        Ok(())
    })();
    // SAFETY: the attributes outlive the call.
    let unloaded = on(KEY, &mut |key| unsafe { nt::NtUnloadKey(key) });
    result?;
    expect("NtUnloadKey", unloaded, STATUS_SUCCESS)?;
    let written = crate::io::file::read_kernel_file_bytes("\\??\\C:\\NKHIVEA\\NKHIVE.DAT")
        .map_err(|_| "the hive's file could not be read")?;
    if !written.windows(7).any(|bytes| bytes == b"NkValue") {
        return Err("a hive was not flushed to the file it was loaded from");
    }
    for name in ["", ".LOG1", ".LOG2"] {
        let name = alloc::format!("\\??\\C:\\NKHIVEA\\NKHIVE.DAT{name}");
        if there(&name).is_ok() {
            delete(&name, FILE_NON_DIRECTORY)?;
        }
    }
    delete("\\??\\C:\\NKHIVEA", DIRECTORY)?;
    delete("\\??\\C:\\NKHIVEB", DIRECTORY)
}

fn run_lazy(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::loader::boot_file("fastfat.sys").is_none() {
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
    crate::object::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty())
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
    .any(|file| crate::loader::boot_file(file).is_none())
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
    if crate::loader::boot_file("fastfat.sys").is_none() {
        r.skip_rest(format_args!("module fastfat.sys not provided"));
        return;
    }
    if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
        r.fail("fat.pagefile", format_args!("{why}"));
        return;
    }
    r.check("fat.pagefile", pagefile_proof);
}

/// Verify `FsRtlIsPagingFile` and `FsRtlIsSystemPagingFile` both recognize the
/// first active paging file's `FILE_OBJECT`.
pub(crate) fn verify_pagefile_fsrtl_recognized() -> bool {
    let Some(file_ref) = crate::memory::pagefile::ref_pagefile_object(0) else {
        return false;
    };
    let file_ptr = file_ref.as_ptr();
    // SAFETY: `file_ref` keeps the `FILE_OBJECT` live.
    let a = unsafe { crate::fsrtl::exports::FsRtlIsPagingFile(file_ptr.cast()) };
    // SAFETY: `file_ref` keeps the `FILE_OBJECT` live.
    let b = unsafe { crate::fsrtl::exports::FsRtlIsSystemPagingFile(file_ptr.cast()) };
    a != 0 && b != 0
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
    use crate::lib::memory::protect::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READONLY, PAGE_READWRITE,
    };
    use crate::memory;
    use crate::process::process;
    use crate::syscall::zw;
    use core::ffi::c_void;
    use nk_ntabi::io::UNICODE_STRING;

    const PF_MIN: i64 = 2 * 1024 * 1024;
    const PF_MAX: i64 = 8 * 1024 * 1024;
    const TEST_PAGES: usize = 1024; // 4 MiB (> PF_MIN, forces dynamic growth)
    const TEST_BYTES: usize = TEST_PAGES * memory::PAGE_SIZE;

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
    if !memory::pagefile::has_pagefile() {
        return Err("pagefile manager reports no active pagefile");
    }
    if !verify_pagefile_fsrtl_recognized() {
        return Err("FsRtlIsPagingFile / FsRtlIsSystemPagingFile returned 0 for active pagefile");
    }

    let proc_ref = process::create_minimal(b"nkpf.exe", process::system_ref(), false)
        .map_err(|_| "create_minimal for pagefile proof failed")?;

    let res = process::with_attached_process(&proc_ref, |_| -> Result<(), &'static str> {
        let cur = (-1isize) as usize as *mut c_void;
        let mut base: *mut c_void = core::ptr::null_mut();
        let mut size: usize = TEST_BYTES;
        // SAFETY: attached to user process; kernel pointers to out params.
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
            return Err("ZwAllocateVirtualMemory(4 MiB) failed");
        }

        // Fill all 1024 pages with deterministic per-page 64-bit patterns.
        let mut page_buf = vec![0u64; memory::PAGE_SIZE / 8];
        for p in 0..TEST_PAGES {
            for (w, slot) in page_buf.iter_mut().enumerate() {
                *slot = ((p as u64) << 32) ^ (w as u64) ^ 0xA55A_1337_0000_0000;
            }
            let dst = base.wrapping_byte_add(p * memory::PAGE_SIZE);
            let mut written = 0usize;
            // SAFETY: valid kernel buffer and user VA inside our process.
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
        let initial_pf_pages = memory::pagefile::total_pages();
        let free_before = memory::free_frame_count();
        let swapped = memory::trim::swap_out_space(space, TEST_PAGES, true);
        let free_after = memory::free_frame_count();
        let pf_stats = memory::pagefile::stats();
        let (out_cnt, _) = memory::pagefile::swap_counts();
        if swapped != TEST_PAGES
            || pf_stats.used_pages != TEST_PAGES as u64
            || out_cnt < TEST_PAGES as u64
        {
            return Err("swap_out_space did not swap all 1024 pages to pagefile");
        }
        if pf_stats.total_pages <= initial_pf_pages
            || memory::pagefile::total_pages() != pf_stats.total_pages
            || pf_stats.total_pages > (PF_MAX as u64 / memory::PAGE_SIZE as u64) - 1
        {
            return Err("pagefile did not dynamically grow within [min, max]");
        }
        if free_after < free_before + (TEST_PAGES as u64 / 2) {
            return Err("swap_out_space did not reclaim physical frames");
        }

        // Demand swap-in all 1024 pages and verify every word bit-for-bit.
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
                return Err("ZwReadVirtualMemory swap-in failed");
            }
            for (w, &got) in read_buf.iter().enumerate() {
                let expect = ((p as u64) << 32) ^ (w as u64) ^ 0xA55A_1337_0000_0000;
                if got != expect {
                    return Err("swapped-in page data mismatch");
                }
            }
        }
        let (out_before_clean, in_cnt) = memory::pagefile::swap_counts();
        if in_cnt < TEST_PAGES as u64 || memory::pagefile::stats().used_pages != TEST_PAGES as u64 {
            return Err("read-only swap-in did not retain clean pagefile slots");
        }
        // Clean re-eviction must reuse the retained swap slots with zero disk writes.
        let swapped_clean = memory::trim::swap_out_space(space, TEST_PAGES, true);
        let (out_after_clean, _) = memory::pagefile::swap_counts();
        if swapped_clean != TEST_PAGES
            || out_after_clean != out_before_clean
            || memory::pagefile::stats().used_pages != TEST_PAGES as u64
        {
            return Err("clean swap-out did not reuse retained slots with zero writes");
        }
        // Fault the first 64 pages back in read-only and verify data integrity.
        for p in 0..64usize {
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
                return Err("swap-in after clean re-eviction failed");
            }
            for (w, &got) in read_buf.iter().enumerate() {
                let expect = ((p as u64) << 32) ^ (w as u64) ^ 0xA55A_1337_0000_0000;
                if got != expect {
                    return Err("clean re-eviction data mismatch");
                }
            }
        }

        // Round 2: modify 64 pages, swap out, protect swapped PTEs to PAGE_READONLY,
        // and verify modified contents fault back cleanly.
        for p in 0..64usize {
            let marker = 0xCAFE_BABE_0000_0000u64 | (p as u64);
            let dst = base.wrapping_byte_add(p * memory::PAGE_SIZE);
            let mut written = 0usize;
            // SAFETY: valid pointers.
            let _ = unsafe {
                zw::ZwWriteVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    dst,
                    (&raw const marker).cast(),
                    8,
                    &raw mut written,
                )
            };
        }
        let swapped2 = memory::trim::swap_out_space(space, 64, true);
        if swapped2 < 64 {
            return Err("second swap_out_space swapped fewer than 64 pages");
        }
        let mut pb = base;
        let mut ps = 64 * memory::PAGE_SIZE;
        let mut old_p = 0u32;
        // SAFETY: valid pointers.
        let st_p = unsafe {
            zw::ZwProtectVirtualMemory(
                nk_ntabi::ob::Handle::from_raw(cur),
                &raw mut pb,
                &raw mut ps,
                PAGE_READONLY,
                &raw mut old_p,
            )
        };
        if st_p != STATUS_SUCCESS || old_p != PAGE_READWRITE {
            return Err("ZwProtectVirtualMemory on swapped Pagefile PTEs failed");
        }
        for p in 0..64usize {
            let mut got = 0u64;
            let mut nread = 0usize;
            let src = base.wrapping_byte_add(p * memory::PAGE_SIZE);
            // SAFETY: valid pointers.
            let st_r = unsafe {
                zw::ZwReadVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    src,
                    (&raw mut got).cast(),
                    8,
                    &raw mut nread,
                )
            };
            let expect = 0xCAFE_BABE_0000_0000u64 | (p as u64);
            if st_r != STATUS_SUCCESS || nread != 8 || got != expect {
                return Err("round-2 swapped-in marker mismatch");
            }
        }

        let mut fsize = 0usize;
        // SAFETY: release entire private VAD.
        let st_f = unsafe {
            zw::ZwFreeVirtualMemory(
                nk_ntabi::ob::Handle::from_raw(cur),
                &raw mut base,
                &raw mut fsize,
                MEM_RELEASE,
            )
        };
        if st_f != STATUS_SUCCESS {
            return Err("ZwFreeVirtualMemory after swap proof failed");
        }
        if memory::pagefile::stats().used_pages != 0 {
            return Err("MEM_RELEASE did not release all retained and swapped slots");
        }

        // Round 2b: Retained clean swap slots must be discarded whenever
        // `protect_one_page`, `reset_write_watch`, or `probe_and_lock_user_pin`
        // clears the hardware Dirty bit or enables direct-map writes; otherwise
        // a later `swap_out_space` would silently revert data to stale disk bytes.
        {
            use crate::lib::memory::protect::MEM_WRITE_WATCH;
            const P: usize = memory::PAGE_SIZE;
            let mut ww_base: *mut c_void = core::ptr::null_mut();
            let mut ww_sz: usize = 3 * P;
            // SAFETY: attached to `nkpf.exe`; kernel out-pointers are valid.
            let st_a = unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut ww_base,
                    0,
                    &raw mut ww_sz,
                    MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH,
                    PAGE_READWRITE,
                )
            };
            if st_a != STATUS_SUCCESS || ww_base.is_null() {
                return Err("round-2b MEM_WRITE_WATCH allocation failed");
            }
            // Write initial pattern 0x1111_... to all 3 pages and swap them out.
            for i in 0..3usize {
                let v = 0x1111_0000_0000_0000u64 | (i as u64);
                let mut written = 0usize;
                // SAFETY: valid kernel buffer and committed user VA.
                let st_w = unsafe {
                    zw::ZwWriteVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        ww_base.wrapping_byte_add(i * P),
                        (&raw const v).cast(),
                        8,
                        &raw mut written,
                    )
                };
                if st_w != STATUS_SUCCESS || written != 8 {
                    return Err("round-2b initial write failed");
                }
            }
            if memory::trim::swap_out_space(space, 3, true) < 3 {
                return Err("round-2b initial swap_out_space failed");
            }
            // Clean read-only swap-in retains `HAS_SWAP_SLOT` on all 3 pages.
            for i in 0..3usize {
                let mut got = 0u64;
                let mut nread = 0usize;
                // SAFETY: valid kernel buffer and user VA.
                let st_r = unsafe {
                    zw::ZwReadVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        ww_base.wrapping_byte_add(i * P),
                        (&raw mut got).cast(),
                        8,
                        &raw mut nread,
                    )
                };
                if st_r != STATUS_SUCCESS || got != (0x1111_0000_0000_0000u64 | (i as u64)) {
                    return Err("round-2b clean swap-in mismatch");
                }
            }

            // Page 0: direct user write (sets HW Dirty), then `ZwProtectVirtualMemory`
            // to `PAGE_READONLY` (clears HW Dirty on the new PTE).
            let p0_addr = ww_base.addr();
            let v0 = 0x2222_0000_0000_0000u64;
            let ptr0 = memory::user::UserPtr::<u64>::new(p0_addr).ok_or("round-2b ptr0")?;
            memory::user::write_pod_user(ptr0, &v0).map_err(|_| "round-2b write p0")?;
            let mut prot_b = ww_base;
            let mut prot_s = P;
            let mut old_p = 0u32;
            // SAFETY: valid pointers for `ZwProtectVirtualMemory`.
            let st_p = unsafe {
                zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut prot_b,
                    &raw mut prot_s,
                    PAGE_READONLY,
                    &raw mut old_p,
                )
            };
            if st_p != STATUS_SUCCESS {
                return Err("round-2b ZwProtectVirtualMemory failed");
            }

            // Page 1: direct user write (sets HW Dirty), then `ZwResetWriteWatch`
            // (clears HW Dirty via `arm_write_watch_slot`).
            let p1_addr = ww_base.addr() + P;
            let v1 = 0x3333_0000_0000_0000u64;
            let ptr1 = memory::user::UserPtr::<u64>::new(p1_addr).ok_or("round-2b ptr1")?;
            memory::user::write_pod_user(ptr1, &v1).map_err(|_| "round-2b write p1")?;
            // SAFETY: valid user range for `ZwResetWriteWatch`.
            let st_rw = unsafe {
                zw::ZwResetWriteWatch(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    ww_base.wrapping_byte_add(P),
                    P,
                )
            };
            if st_rw != STATUS_SUCCESS {
                return Err("round-2b ZwResetWriteWatch failed");
            }

            // Page 2: direct-map write via `probe_and_lock_user_pin(..., true)`
            // (simulates `MmProbeAndLockPages(IoWriteAccess)` / DMA, bypassing PTE D).
            let p2_addr = ww_base.addr() + 2 * P;
            let v2 = 0x4444_0000_0000_0000u64;
            let (pin, pa2) = memory::vm::probe_and_lock_user_pin(p2_addr as u64, true)
                .map_err(|_| "round-2b probe_and_lock_user_pin failed")?;
            let dst2 = memory::phys_to_virt(pa2).cast::<u64>();
            // SAFETY: `pin` keeps `pa2` pinned in the PFN database and aligned to 8.
            unsafe { dst2.write(v2) };
            drop(pin);

            // Swap all 3 modified pages out and demand-fault them back; all 3
            // must preserve their updated values rather than reverting to 0x1111.
            if memory::trim::swap_out_space(space, 3, true) < 3 {
                return Err("round-2b post-modify swap_out_space failed");
            }
            let expected = [v0, v1, v2];
            for (i, &want) in expected.iter().enumerate() {
                let mut got = 0u64;
                let mut nread = 0usize;
                // SAFETY: valid kernel buffer and user VA.
                let st_r = unsafe {
                    zw::ZwReadVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        ww_base.wrapping_byte_add(i * P),
                        (&raw mut got).cast(),
                        8,
                        &raw mut nread,
                    )
                };
                if st_r != STATUS_SUCCESS || nread != 8 || got != want {
                    return Err("round-2b retained swap slot silently reverted modified page");
                }
            }
            let mut ww_fsz = 0usize;
            // SAFETY: release 3-page test VAD.
            let st_f2 = unsafe {
                zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut ww_base,
                    &raw mut ww_fsz,
                    MEM_RELEASE,
                )
            };
            if st_f2 != STATUS_SUCCESS || memory::pagefile::stats().used_pages != 0 {
                return Err("round-2b cleanup failed");
            }
        }

        // Round 3 (M-10): Pagefile-backed section prototype PTEs trim to
        // `ModifiedNoWrite`, swap out to the active FAT32 paging file via
        // `swap_out_pagefile_sections`, reclaim physical frames, and demand-fault
        // back bit-for-bit on read.
        {
            use nk_ntabi::mm::{SEC_COMMIT, SECTION_ALL_ACCESS, VIEW_UNMAP};
            const SEC_PAGES: usize = 64;
            const SEC_BYTES: usize = SEC_PAGES * memory::PAGE_SIZE;

            let mut sec_h = nk_ntabi::ob::Handle::NULL;
            let max_sz: i64 = SEC_BYTES as i64;
            // SAFETY: kernel-mode ZwCreateSection for anonymous pagefile section.
            let st_s = unsafe {
                zw::ZwCreateSection(
                    &raw mut sec_h,
                    SECTION_ALL_ACCESS,
                    core::ptr::null(),
                    &raw const max_sz,
                    PAGE_READWRITE,
                    SEC_COMMIT,
                    nk_ntabi::ob::Handle::NULL,
                )
            };
            if st_s != STATUS_SUCCESS || sec_h.is_null() {
                return Err("ZwCreateSection for pagefile-section swap proof failed");
            }
            let mut sec_base: *mut c_void = core::ptr::null_mut();
            let mut view_sz: usize = SEC_BYTES;
            // SAFETY: kernel-mode ZwMapViewOfSection into attached `pfswap`.
            let st_m = unsafe {
                zw::ZwMapViewOfSection(
                    sec_h,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut sec_base,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut view_sz,
                    VIEW_UNMAP,
                    0,
                    PAGE_READWRITE,
                )
            };
            if st_m != STATUS_SUCCESS || sec_base.is_null() {
                let _ = zw::ZwClose(sec_h);
                return Err("ZwMapViewOfSection for pagefile-section swap proof failed");
            }

            let mut wbuf = vec![0u64; memory::PAGE_SIZE / 8];
            for p in 0..SEC_PAGES {
                for (w, slot) in wbuf.iter_mut().enumerate() {
                    *slot = ((p as u64) << 40) ^ (w as u64) ^ 0x5EED_FACE_0000_0000;
                }
                let dst = sec_base.wrapping_byte_add(p * memory::PAGE_SIZE);
                let mut written = 0usize;
                // SAFETY: valid kernel buffer and mapped view VA.
                let st_w = unsafe {
                    zw::ZwWriteVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        dst,
                        wbuf.as_ptr().cast(),
                        memory::PAGE_SIZE,
                        &raw mut written,
                    )
                };
                if st_w != STATUS_SUCCESS || written != memory::PAGE_SIZE {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), sec_base)
                    };
                    let _ = zw::ZwClose(sec_h);
                    return Err("ZwWriteVirtualMemory on pagefile section failed");
                }
            }

            let reclaimable_before = memory::free_frame_count() + memory::pool::frames();
            // Trim the view to `ModifiedNoWrite` and swap its frames to the FAT32 pagefile.
            let _ = memory::trim::trim_pass(256, true);
            let mnw_before = memory::pfn::counts()[3];
            let swapped_sec = memory::trim::swap_out_pagefile_sections(SEC_PAGES);
            let mnw_after = memory::pfn::counts()[3];
            let reclaimable_after = memory::free_frame_count() + memory::pool::frames();
            if swapped_sec != SEC_PAGES
                || memory::pagefile::stats().used_pages < SEC_PAGES as u64
                || mnw_before.saturating_sub(mnw_after) < SEC_PAGES as u64
            {
                // SAFETY: valid mapped view VA in current process.
                let _ = unsafe {
                    zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), sec_base)
                };
                let _ = zw::ZwClose(sec_h);
                return Err("pagefile-section frames did not swap out to disk pagefile");
            }
            if reclaimable_after < reclaimable_before + SEC_PAGES as u64 {
                // SAFETY: valid mapped view VA in current process.
                let _ = unsafe {
                    zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), sec_base)
                };
                let _ = zw::ZwClose(sec_h);
                return Err("pagefile-section swap-out did not reclaim physical frames");
            }
            for p in 0..SEC_PAGES {
                let va = (sec_base as u64) + (p * memory::PAGE_SIZE) as u64;
                if space.translate(va).is_some() {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), sec_base)
                    };
                    let _ = zw::ZwClose(sec_h);
                    return Err("pagefile-section page still hardware-mapped after swap-out");
                }
            }

            // Demand-fault all `SEC_PAGES` pages back from disk and verify every word bit-for-bit.
            for p in 0..SEC_PAGES {
                let src = sec_base.wrapping_byte_add(p * memory::PAGE_SIZE);
                let mut nread = 0usize;
                // SAFETY: valid kernel buffer and mapped view VA.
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
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), sec_base)
                    };
                    let _ = zw::ZwClose(sec_h);
                    return Err("ZwReadVirtualMemory pagefile-section swap-in failed");
                }
                for (w, &got) in read_buf.iter().enumerate() {
                    let expect = ((p as u64) << 40) ^ (w as u64) ^ 0x5EED_FACE_0000_0000;
                    if got != expect {
                        // SAFETY: valid mapped view VA in current process.
                        let _ = unsafe {
                            zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), sec_base)
                        };
                        let _ = zw::ZwClose(sec_h);
                        return Err("pagefile-section swapped-in data mismatch");
                    }
                }
            }
            if memory::pagefile::stats().used_pages != 0 {
                // SAFETY: valid mapped view VA in current process.
                let _ = unsafe {
                    zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), sec_base)
                };
                let _ = zw::ZwClose(sec_h);
                return Err("pagefile-section swap-in did not release all swap slots");
            }

            // SAFETY: valid mapped view VA in current process.
            let _ =
                unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), sec_base) };
            let _ = zw::ZwClose(sec_h);
            memory::pfn::check()?;
        }

        // Round 3b (Ring 1 Audit #1 & #2): Deterministic pagefile-section
        // swap-out races: (1) re-dirtying a `WRITE_IN_PROGRESS` frame and
        // unmapping before Phase 3 must NOT lose the new write to stale disk
        // contents; (2) closing the section while Phase 2 write is in flight
        // must NOT leak pagefile swap slots or `Subsection` pool blocks.
        {
            use crate::kcore::{thread, wait};
            use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use nk_ntabi::ke::KEVENT;
            use nk_ntabi::mm::{SEC_COMMIT, SECTION_ALL_ACCESS, VIEW_UNMAP};

            const RACE_PAGES: usize = 16;
            const RACE_BYTES: usize = RACE_PAGES * memory::PAGE_SIZE;
            const OLD_VAL: u64 = 0x1111_2222_3333_4444;
            const NEW_VAL: u64 = 0x9999_AAAA_BBBB_CCCC;

            struct SwapWorkerCtx {
                start_ev: KEVENT,
                done_ev: KEVENT,
                swapped: AtomicUsize,
                stop: AtomicBool,
            }

            fn swap_worker(arg: usize) {
                // SAFETY: `arg` points to stack-pinned `SwapWorkerCtx` alive until join.
                let ctx = unsafe { &*(arg as *const SwapWorkerCtx) };
                loop {
                    // SAFETY: `start_ev` is initialized.
                    unsafe { wait::wait(Some((&raw const ctx.start_ev).cast_mut().cast()), None) };
                    if ctx.stop.load(Ordering::Acquire) {
                        return;
                    }
                    let n = memory::trim::swap_out_pagefile_sections(RACE_PAGES);
                    ctx.swapped.store(n, Ordering::Release);
                    // SAFETY: `done_ev` is initialized.
                    unsafe { wait::set_event_raw((&raw const ctx.done_ev).cast_mut(), 0) };
                }
            }

            let mut wctx = SwapWorkerCtx {
                // SAFETY: initialized via `init_event_raw` below.
                start_ev: unsafe { core::mem::zeroed() },
                // SAFETY: initialized via `init_event_raw` below.
                done_ev: unsafe { core::mem::zeroed() },
                swapped: AtomicUsize::new(0),
                stop: AtomicBool::new(false),
            };
            // SAFETY: initializing local `KEVENT` fields in `wctx`.
            unsafe {
                wait::init_event_raw(
                    &raw mut wctx.start_ev,
                    crate::kcore::EventKind::Synchronization,
                    false,
                );
                wait::init_event_raw(
                    &raw mut wctx.done_ev,
                    crate::kcore::EventKind::Synchronization,
                    false,
                );
            }
            let before_threads = thread::count();
            thread::create(
                swap_worker,
                (&raw const wctx).addr(),
                thread::NORMAL_PRIORITY + 1,
                thread::ANYWHERE,
            )
            .map_err(|_| "failed to spawn pagefile swap-race worker")?;

            let race_res = (|| -> Result<(), &'static str> {
                // Subcase 1: Concurrent re-dirty during `swap_out_pagefile_sections`.
                let mut sec_h = nk_ntabi::ob::Handle::NULL;
                let max_sz = RACE_BYTES as i64;
                // SAFETY: kernel-mode ZwCreateSection.
                let st_s = unsafe {
                    zw::ZwCreateSection(
                        &raw mut sec_h,
                        SECTION_ALL_ACCESS,
                        core::ptr::null(),
                        &raw const max_sz,
                        PAGE_READWRITE,
                        SEC_COMMIT,
                        nk_ntabi::ob::Handle::NULL,
                    )
                };
                if st_s != STATUS_SUCCESS || sec_h.is_null() {
                    return Err("swap-race: ZwCreateSection failed");
                }
                let mut base_va: *mut c_void = core::ptr::null_mut();
                let mut vsz = RACE_BYTES;
                // SAFETY: map view to populate initial pages.
                let st_m = unsafe {
                    zw::ZwMapViewOfSection(
                        sec_h,
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut base_va,
                        0,
                        0,
                        core::ptr::null_mut(),
                        &raw mut vsz,
                        VIEW_UNMAP,
                        0,
                        PAGE_READWRITE,
                    )
                };
                if st_m != STATUS_SUCCESS || base_va.is_null() {
                    let _ = zw::ZwClose(sec_h);
                    return Err("swap-race: initial ZwMapViewOfSection failed");
                }
                let mut page0_pa = memory::Pa::ZERO;
                for p in 0..RACE_PAGES {
                    let va = base_va.wrapping_byte_add(p * memory::PAGE_SIZE);
                    let val = OLD_VAL ^ (p as u64);
                    let mut wr = 0usize;
                    // SAFETY: valid user VA and kernel buffer.
                    let _ = unsafe {
                        zw::ZwWriteVirtualMemory(
                            nk_ntabi::ob::Handle::from_raw(cur),
                            va,
                            (&raw const val).cast(),
                            8,
                            &raw mut wr,
                        )
                    };
                    if p == 0 {
                        page0_pa = space
                            .translate(va.addr() as u64)
                            .ok_or("swap-race: page 0 not mapped")?;
                    }
                }
                // Unmap so `share_count` drops to 0 and frames enter
                // `ModifiedNoWrite`, then kick the worker to swap them out.
                let (out_before, _) = memory::pagefile::swap_counts();
                // SAFETY: unmap view before racing with swap-out.
                let _ = unsafe {
                    zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), base_va)
                };
                // SAFETY: wake worker thread to enter Phase 1/2 swap-out.
                unsafe { wait::set_event_raw(&raw mut wctx.start_ev, 0) };
                // Spin briefly until page 0 enters `WRITE_IN_PROGRESS`.
                let mut saw_wip = false;
                for _ in 0..200_000u32 {
                    if crate::testhooks::pfn_has_write_in_progress(page0_pa) {
                        saw_wip = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                if saw_wip {
                    // Re-map page 0, overwrite with `NEW_VAL`, and immediately
                    // unmap so `share_count` drops back to 0 before Phase 3!
                    let mut rbase: *mut c_void = core::ptr::null_mut();
                    let mut rvsz = memory::PAGE_SIZE;
                    // SAFETY: map page 0 while `WRITE_IN_PROGRESS` is active.
                    let st_rm = unsafe {
                        zw::ZwMapViewOfSection(
                            sec_h,
                            nk_ntabi::ob::Handle::from_raw(cur),
                            &raw mut rbase,
                            0,
                            0,
                            core::ptr::null_mut(),
                            &raw mut rvsz,
                            VIEW_UNMAP,
                            0,
                            PAGE_READWRITE,
                        )
                    };
                    if st_rm == STATUS_SUCCESS && !rbase.is_null() {
                        let new_v = NEW_VAL;
                        let mut wr = 0usize;
                        // SAFETY: write new value while Phase 2 disk I/O is in flight.
                        let _ = unsafe {
                            zw::ZwWriteVirtualMemory(
                                nk_ntabi::ob::Handle::from_raw(cur),
                                rbase,
                                (&raw const new_v).cast(),
                                8,
                                &raw mut wr,
                            )
                        };
                        // SAFETY: unmap view before Phase 3 runs.
                        let _ = unsafe {
                            zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), rbase)
                        };
                    }
                }
                // SAFETY: wait for worker swap-out to finish.
                unsafe { wait::wait(Some((&raw mut wctx.done_ev).cast()), None) };
                let (out_after, _) = memory::pagefile::swap_counts();
                if saw_wip {
                    // Round 1 must NOT evict re-dirtied page 0 using the stale
                    // disk copy: either page 0 stayed in RAM (`swapped < RACE_PAGES`)
                    // or Round 2 rewrote page 0 with `NEW_VAL` (`out_after > out_before + RACE_PAGES`).
                    let rewrote = out_after.saturating_sub(out_before) > RACE_PAGES as u64;
                    let stayed_in_ram = wctx.swapped.load(Ordering::Acquire) < RACE_PAGES;
                    if !rewrote && !stayed_in_ram {
                        let _ = zw::ZwClose(sec_h);
                        return Err(
                            "swap-race: re-dirtied WRITE_IN_PROGRESS page was evicted to stale swap",
                        );
                    }
                    let mut cbase: *mut c_void = core::ptr::null_mut();
                    let mut cvsz = memory::PAGE_SIZE;
                    // SAFETY: map page 0 to read back final value.
                    let st_cm = unsafe {
                        zw::ZwMapViewOfSection(
                            sec_h,
                            nk_ntabi::ob::Handle::from_raw(cur),
                            &raw mut cbase,
                            0,
                            0,
                            core::ptr::null_mut(),
                            &raw mut cvsz,
                            VIEW_UNMAP,
                            0,
                            PAGE_READWRITE,
                        )
                    };
                    if st_cm != STATUS_SUCCESS || cbase.is_null() {
                        let _ = zw::ZwClose(sec_h);
                        return Err("swap-race: verify ZwMapViewOfSection failed");
                    }
                    let mut got = 0u64;
                    let mut nrd = 0usize;
                    // SAFETY: read page 0 back after swap-out completed.
                    let _ = unsafe {
                        zw::ZwReadVirtualMemory(
                            nk_ntabi::ob::Handle::from_raw(cur),
                            cbase,
                            (&raw mut got).cast(),
                            8,
                            &raw mut nrd,
                        )
                    };
                    // SAFETY: unmap verification view.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), cbase)
                    };
                    if got != NEW_VAL {
                        let _ = zw::ZwClose(sec_h);
                        return Err(
                            "swap-race: concurrent write during swap-out was silently lost",
                        );
                    }
                }
                let _ = zw::ZwClose(sec_h);

                // Subcase 2: Close section while `swap_out_pagefile_sections` is in Phase 2.
                let mut sec_h2 = nk_ntabi::ob::Handle::NULL;
                // SAFETY: kernel-mode ZwCreateSection.
                let st_s2 = unsafe {
                    zw::ZwCreateSection(
                        &raw mut sec_h2,
                        SECTION_ALL_ACCESS,
                        core::ptr::null(),
                        &raw const max_sz,
                        PAGE_READWRITE,
                        SEC_COMMIT,
                        nk_ntabi::ob::Handle::NULL,
                    )
                };
                if st_s2 != STATUS_SUCCESS || sec_h2.is_null() {
                    return Err("swap-close-race: ZwCreateSection failed");
                }
                let mut base2: *mut c_void = core::ptr::null_mut();
                let mut vsz2 = RACE_BYTES;
                // SAFETY: map view to dirty all 16 pages.
                let st_m2 = unsafe {
                    zw::ZwMapViewOfSection(
                        sec_h2,
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut base2,
                        0,
                        0,
                        core::ptr::null_mut(),
                        &raw mut vsz2,
                        VIEW_UNMAP,
                        0,
                        PAGE_READWRITE,
                    )
                };
                if st_m2 != STATUS_SUCCESS || base2.is_null() {
                    let _ = zw::ZwClose(sec_h2);
                    return Err("swap-close-race: ZwMapViewOfSection failed");
                }
                let mut p2_pa = memory::Pa::ZERO;
                for p in 0..RACE_PAGES {
                    let va = base2.wrapping_byte_add(p * memory::PAGE_SIZE);
                    let val = 0x5555_6666_7777_8888u64 ^ (p as u64);
                    let mut wr = 0usize;
                    // SAFETY: write dirty marker.
                    let _ = unsafe {
                        zw::ZwWriteVirtualMemory(
                            nk_ntabi::ob::Handle::from_raw(cur),
                            va,
                            (&raw const val).cast(),
                            8,
                            &raw mut wr,
                        )
                    };
                    if p == 0 {
                        p2_pa = space
                            .translate(va.addr() as u64)
                            .ok_or("swap-close-race: page 0 not mapped")?;
                    }
                }
                // SAFETY: unmap view before starting swap-out.
                let _ =
                    unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), base2) };
                // SAFETY: wake worker thread to start Phase 1/2 swap-out.
                unsafe { wait::set_event_raw(&raw mut wctx.start_ev, 0) };
                for _ in 0..200_000u32 {
                    if crate::testhooks::pfn_has_write_in_progress(p2_pa) {
                        break;
                    }
                    core::hint::spin_loop();
                }
                // Close section handle while swap-out write is in flight!
                let _ = zw::ZwClose(sec_h2);
                // SAFETY: wait for worker swap-out to finish.
                unsafe { wait::wait(Some((&raw mut wctx.done_ev).cast()), None) };
                if memory::pagefile::stats().used_pages != 0 {
                    return Err(
                        "swap-close-race: closing section during swap-out leaked swap slots",
                    );
                }
                memory::pfn::check()?;
                Ok(())
            })();

            wctx.stop.store(true, Ordering::Release);
            // SAFETY: wake worker to exit.
            unsafe { wait::set_event_raw(&raw mut wctx.start_ev, 0) };
            while thread::count() != before_threads {
                thread::yield_now();
            }
            race_res?;
        }

        // Round 4 (Ring 1): Commit-limit charges past current RAM + pagefile
        // size dynamically extend the paging file up to `PF_MAX` across
        // new-VAD commit, existing-VAD commit, and `SEC_COMMIT` section
        // creation/extension, and still fail with `STATUS_COMMITMENT_LIMIT`
        // once `PF_MAX` is reached.
        {
            use nk_ntabi::mm::{SEC_COMMIT, SECTION_ALL_ACCESS};
            let commit_baseline = memory::committed_pages();

            // 4a. `MEM_RESERVE | MEM_COMMIT` past current `commit_limit()`.
            let pf_before = memory::pagefile::total_pages();
            let headroom = memory::commit_limit().saturating_sub(memory::committed_pages());
            let mut b1: *mut c_void = core::ptr::null_mut();
            let mut s1 = usize::try_from((headroom + 64) * memory::PAGE_SIZE as u64)
                .map_err(|_| "commit-grow size overflow")?;
            // SAFETY: attached to user process; kernel pointers to out params.
            let st1 = unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut b1,
                    0,
                    &raw mut s1,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            if st1 != STATUS_SUCCESS || b1.is_null() {
                return Err("MEM_RESERVE|MEM_COMMIT past commit_limit did not grow pagefile");
            }
            if memory::pagefile::total_pages() <= pf_before {
                let mut z = 0usize;
                // SAFETY: valid user allocation.
                let _ = unsafe {
                    zw::ZwFreeVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut b1,
                        &raw mut z,
                        MEM_RELEASE,
                    )
                };
                return Err("MEM_RESERVE|MEM_COMMIT succeeded without growing pagefile");
            }
            let mut z1 = 0usize;
            // SAFETY: release allocation `b1`.
            let _ = unsafe {
                zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut b1,
                    &raw mut z1,
                    MEM_RELEASE,
                )
            };

            // 4b. Commit an existing `MEM_RESERVE` VAD past new `commit_limit()`.
            let pf_before2 = memory::pagefile::total_pages();
            let headroom2 = memory::commit_limit().saturating_sub(memory::committed_pages());
            let mut b2: *mut c_void = core::ptr::null_mut();
            let mut s2 = usize::try_from((headroom2 + 64) * memory::PAGE_SIZE as u64)
                .map_err(|_| "commit-grow size2 overflow")?;
            // SAFETY: reserve VAD.
            let st_r2 = unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut b2,
                    0,
                    &raw mut s2,
                    MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            if st_r2 != STATUS_SUCCESS || b2.is_null() {
                return Err("MEM_RESERVE for commit-growth test failed");
            }
            // SAFETY: commit existing reserved VAD past current commit_limit.
            let st_c2 = unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut b2,
                    0,
                    &raw mut s2,
                    MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            let mut z2 = 0usize;
            // SAFETY: release allocation `b2`.
            let _ = unsafe {
                zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut b2,
                    &raw mut z2,
                    MEM_RELEASE,
                )
            };
            if st_c2 != STATUS_SUCCESS || memory::pagefile::total_pages() <= pf_before2 {
                return Err("existing-VAD MEM_COMMIT past commit_limit did not grow pagefile");
            }

            // 4c. `ZwCreateSection(SEC_COMMIT)` + `ZwExtendSection` crossing `commit_limit()`.
            let pf_before3 = memory::pagefile::total_pages();
            let headroom3 = memory::commit_limit().saturating_sub(memory::committed_pages());
            let mut sec_h2 = nk_ntabi::ob::Handle::NULL;
            let init_sec_sz = (headroom3 * memory::PAGE_SIZE as u64) as i64;
            // SAFETY: kernel-mode ZwCreateSection.
            let st_s2 = unsafe {
                zw::ZwCreateSection(
                    &raw mut sec_h2,
                    SECTION_ALL_ACCESS,
                    core::ptr::null(),
                    &raw const init_sec_sz,
                    PAGE_READWRITE,
                    SEC_COMMIT,
                    nk_ntabi::ob::Handle::NULL,
                )
            };
            if st_s2 != STATUS_SUCCESS || sec_h2.is_null() {
                return Err("ZwCreateSection at headroom failed");
            }
            let mut ext_sz = ((headroom3 + 16) * memory::PAGE_SIZE as u64) as i64;
            // SAFETY: kernel-mode ZwExtendSection crossing commit_limit.
            let st_ext = unsafe { zw::ZwExtendSection(sec_h2, &raw mut ext_sz) };
            let _ = zw::ZwClose(sec_h2);
            if st_ext != STATUS_SUCCESS || memory::pagefile::total_pages() <= pf_before3 {
                return Err("ZwExtendSection past commit_limit did not grow pagefile");
            }

            // 4d. Requesting beyond `RAM + PF_MAX` still fails with `STATUS_COMMITMENT_LIMIT`.
            let max_headroom = memory::total_usable_frames()
                .saturating_add(PF_MAX as u64 / memory::PAGE_SIZE as u64)
                .saturating_sub(memory::committed_pages());
            let mut b3: *mut c_void = core::ptr::null_mut();
            let mut s3 = usize::try_from((max_headroom + 64) * memory::PAGE_SIZE as u64)
                .map_err(|_| "commit-limit overflow")?;
            // SAFETY: expected to fail with STATUS_COMMITMENT_LIMIT.
            let st_over = unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut b3,
                    0,
                    &raw mut s3,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            if st_over != STATUS_COMMITMENT_LIMIT {
                return Err("allocation past RAM+PF_MAX did not return STATUS_COMMITMENT_LIMIT");
            }
            if memory::committed_pages() != commit_baseline {
                return Err("commit-growth round leaked global commit charge");
            }
        }

        // Round 5: Copy-on-write pages inside a mapped section charge commit on
        // COW break, swap out via `swap_out_space`, fault back bit-for-bit, and
        // uncharge commit plus release swap slots on view unmap.
        {
            use nk_ntabi::mm::{SEC_COMMIT, SECTION_ALL_ACCESS, VIEW_UNMAP};
            const PAGE_WRITECOPY: u32 = 0x08;
            const COW_PAGES: usize = 8;
            const COW_BYTES: usize = COW_PAGES * memory::PAGE_SIZE;

            let commit_before_sec = memory::committed_pages();
            let mut cow_sec = nk_ntabi::ob::Handle::NULL;
            let cow_sz = COW_BYTES as i64;
            // SAFETY: kernel-mode ZwCreateSection for COW swap proof.
            let st_cs = unsafe {
                zw::ZwCreateSection(
                    &raw mut cow_sec,
                    SECTION_ALL_ACCESS,
                    core::ptr::null(),
                    &raw const cow_sz,
                    PAGE_READWRITE,
                    SEC_COMMIT,
                    nk_ntabi::ob::Handle::NULL,
                )
            };
            if st_cs != STATUS_SUCCESS || cow_sec.is_null() {
                return Err("cow-swap: ZwCreateSection failed");
            }
            let mut cow_base: *mut c_void = core::ptr::null_mut();
            let mut cow_vsz = COW_BYTES;
            // SAFETY: map view with PAGE_WRITECOPY into attached process.
            let st_cm = unsafe {
                zw::ZwMapViewOfSection(
                    cow_sec,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut cow_base,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut cow_vsz,
                    VIEW_UNMAP,
                    0,
                    PAGE_WRITECOPY,
                )
            };
            if st_cm != STATUS_SUCCESS || cow_base.is_null() {
                let _ = zw::ZwClose(cow_sec);
                return Err("cow-swap: ZwMapViewOfSection failed");
            }
            let commit_before_cow = memory::committed_pages();
            for p in 0..COW_PAGES {
                let dst = cow_base.wrapping_byte_add(p * memory::PAGE_SIZE);
                let marker = 0xC000_0000_55AA_0000u64 | (p as u64);
                let mut wr = 0usize;
                // SAFETY: write triggers COW break on each page of mapped view.
                let st_w = unsafe {
                    zw::ZwWriteVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        dst,
                        (&raw const marker).cast(),
                        8,
                        &raw mut wr,
                    )
                };
                if st_w != STATUS_SUCCESS || wr != 8 {
                    // SAFETY: unmap view on error.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), cow_base)
                    };
                    let _ = zw::ZwClose(cow_sec);
                    return Err("cow-swap: COW write failed");
                }
            }
            if memory::committed_pages() < commit_before_cow + COW_PAGES as u64 {
                // SAFETY: unmap view on error.
                let _ = unsafe {
                    zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), cow_base)
                };
                let _ = zw::ZwClose(cow_sec);
                return Err("cow-swap: COW breaks did not charge commit");
            }
            let swapped_cow = memory::trim::swap_out_space(space, COW_PAGES, true);
            if swapped_cow < COW_PAGES {
                // SAFETY: unmap view on error.
                let _ = unsafe {
                    zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), cow_base)
                };
                let _ = zw::ZwClose(cow_sec);
                return Err("cow-swap: swap_out_space did not swap COW pages");
            }
            for p in 0..COW_PAGES {
                let src = cow_base.wrapping_byte_add(p * memory::PAGE_SIZE);
                let mut got = 0u64;
                let mut rd = 0usize;
                // SAFETY: read swaps COW page back from pagefile.
                let st_r = unsafe {
                    zw::ZwReadVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        src,
                        (&raw mut got).cast(),
                        8,
                        &raw mut rd,
                    )
                };
                let expect = 0xC000_0000_55AA_0000u64 | (p as u64);
                if st_r != STATUS_SUCCESS || rd != 8 || got != expect {
                    // SAFETY: unmap view on error.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), cow_base)
                    };
                    let _ = zw::ZwClose(cow_sec);
                    return Err("cow-swap: COW page readback mismatch");
                }
            }
            // SAFETY: unmap COW view and verify commit + swap slots return to zero.
            let _ =
                unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), cow_base) };
            let _ = zw::ZwClose(cow_sec);
            if memory::committed_pages() != commit_before_sec {
                return Err("cow-swap: unmapping COW view leaked commit charge");
            }
            if memory::pagefile::stats().used_pages != 0 {
                return Err("cow-swap: unmapping COW view leaked pagefile slots");
            }
            memory::pfn::check()?;
        }

        // Round 6: File-backed `SEC_IMAGE` retains prototype pages on `Standby`
        // across last unmap + section close so a relaunch soft-faults the exact
        // same physical frame from RAM, while file deletion (`MmFlushImageSection`)
        // purges and reaps the idle image control area cleanly.
        {
            use crate::lib::memory::pfn::Location;
            use crate::lib::memory::protect::PAGE_EXECUTE_READ;
            use nk_ntabi::mm::{SEC_IMAGE, SECTION_ALL_ACCESS, VIEW_UNMAP};

            const IMG_PATH: &str = "\\??\\C:\\IMGCACHE.EXE";
            const PREF_BASE: u64 = 0x0000_0001_4200_0000;
            let pe_bytes = super::user::synthetic_pe_image(PREF_BASE);
            let h_wr = open_rw(IMG_PATH, 5 /* FILE_OVERWRITE_IF */)?;
            let write_res = file::write(h_wr, &pe_bytes);
            file::close(h_wr);
            if write_res.is_err() {
                return Err("img-standby: failed to write synthetic PE image");
            }

            let open_exec = || -> Result<u64, &'static str> {
                file::open(&OpenRequest {
                    desired_access: 0x0012_00A9, // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
                    share_access: SHARE_READ_WRITE,
                    disposition: 1, // FILE_OPEN
                    ..OpenRequest::new(IMG_PATH)
                })
                .map(|(h, _)| h)
                .map_err(|_| "img-standby: open for SEC_IMAGE failed")
            };

            let cleanup_file = || {
                if let Ok(h_del) = open_rw(IMG_PATH, 1 /* FILE_OPEN */) {
                    let _ = file::set_information(h_del, FILE_DISPOSITION_INFORMATION, &[1]).ok();
                    file::close(h_del);
                }
            };

            // Pass 1: open -> create SEC_IMAGE -> map -> fault `.text` -> unmap -> close.
            let h_f1 = open_exec()?;
            let mut sec1 = nk_ntabi::ob::Handle::NULL;
            // SAFETY: kernel-mode ZwCreateSection on live file handle.
            let st_s1 = unsafe {
                zw::ZwCreateSection(
                    &raw mut sec1,
                    SECTION_ALL_ACCESS,
                    core::ptr::null(),
                    core::ptr::null(),
                    PAGE_EXECUTE_READ,
                    SEC_IMAGE,
                    nk_ntabi::ob::Handle::from_u64(h_f1),
                )
            };
            file::close(h_f1);
            if st_s1 != STATUS_SUCCESS || sec1.is_null() {
                kprintln!("img-standby: pass 1 ZwCreateSection failed: {st_s1:#x}");
                cleanup_file();
                return Err("img-standby: ZwCreateSection(SEC_IMAGE) pass 1 failed");
            }
            let mut base1: *mut c_void = core::ptr::null_mut();
            let mut vsz1 = 0usize;
            // SAFETY: map preferred-base SEC_IMAGE view.
            let st_m1 = unsafe {
                zw::ZwMapViewOfSection(
                    sec1,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut base1,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut vsz1,
                    VIEW_UNMAP,
                    0,
                    PAGE_EXECUTE_READ,
                )
            };
            if st_m1 != STATUS_SUCCESS || base1.addr() as u64 != PREF_BASE {
                let _ = zw::ZwClose(sec1);
                cleanup_file();
                return Err("img-standby: pass 1 map view failed");
            }
            let text_va1 = base1.wrapping_byte_add(0x1000);
            let mut word1 = 0u64;
            let mut rd1 = 0usize;
            // SAFETY: fault `.text` prototype page into RAM.
            let st_r1 = unsafe {
                zw::ZwReadVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    text_va1,
                    (&raw mut word1).cast(),
                    8,
                    &raw mut rd1,
                )
            };
            let pa1 = space.translate(text_va1.addr() as u64);
            // SAFETY: unmap view before closing section handle.
            let _ = unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), base1) };
            let _ = zw::ZwClose(sec1);
            if st_r1 != STATUS_SUCCESS || rd1 != 8 {
                cleanup_file();
                return Err("img-standby: pass 1 .text read failed");
            }
            let Some(pa1) = pa1 else {
                cleanup_file();
                return Err("img-standby: pass 1 .text page not mapped");
            };

            // Prototype page must stay on `Standby` after last unmap + section close.
            if memory::pfn::state(pa1).0 != Location::Standby {
                cleanup_file();
                return Err("img-standby: SEC_IMAGE prototype page was not retained on Standby");
            }

            // Pass 2: reopen file -> create SEC_IMAGE -> map -> read `.text` ->
            // must hit the exact same Standby physical frame!
            let h_f2 = match open_exec() {
                Ok(h) => h,
                Err(e) => {
                    cleanup_file();
                    return Err(e);
                }
            };
            let mut sec2 = nk_ntabi::ob::Handle::NULL;
            // SAFETY: kernel-mode ZwCreateSection on live file handle.
            let st_s2 = unsafe {
                zw::ZwCreateSection(
                    &raw mut sec2,
                    SECTION_ALL_ACCESS,
                    core::ptr::null(),
                    core::ptr::null(),
                    PAGE_EXECUTE_READ,
                    SEC_IMAGE,
                    nk_ntabi::ob::Handle::from_u64(h_f2),
                )
            };
            file::close(h_f2);
            if st_s2 != STATUS_SUCCESS || sec2.is_null() {
                cleanup_file();
                return Err("img-standby: ZwCreateSection(SEC_IMAGE) pass 2 failed");
            }
            let mut base2: *mut c_void = core::ptr::null_mut();
            let mut vsz2 = 0usize;
            // SAFETY: map pass 2 SEC_IMAGE view.
            let st_m2 = unsafe {
                zw::ZwMapViewOfSection(
                    sec2,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut base2,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut vsz2,
                    VIEW_UNMAP,
                    0,
                    PAGE_EXECUTE_READ,
                )
            };
            if st_m2 != STATUS_SUCCESS || base2.addr() as u64 != PREF_BASE {
                let _ = zw::ZwClose(sec2);
                cleanup_file();
                return Err("img-standby: pass 2 map view failed");
            }
            let text_va2 = base2.wrapping_byte_add(0x1000);
            let mut word2 = 0u64;
            let mut rd2 = 0usize;
            // SAFETY: soft-fault `.text` page back from Standby.
            let st_r2 = unsafe {
                zw::ZwReadVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    text_va2,
                    (&raw mut word2).cast(),
                    8,
                    &raw mut rd2,
                )
            };
            let pa2 = space.translate(text_va2.addr() as u64);
            // SAFETY: unmap pass 2 view.
            let _ = unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), base2) };
            let _ = zw::ZwClose(sec2);
            if st_r2 != STATUS_SUCCESS || rd2 != 8 || word2 != word1 || pa2 != Some(pa1) {
                cleanup_file();
                return Err("img-standby: relaunch did not soft-fault retained Standby frame");
            }

            // Deleting the file triggers `MmFlushImageSection(MmFlushForDelete)`,
            // which must purge Standby pages and reap the idle ImageControlArea.
            let h_del = open_rw(IMG_PATH, 1 /* FILE_OPEN */)?;
            let del_res = file::set_information(h_del, FILE_DISPOSITION_INFORMATION, &[1]);
            file::close(h_del);
            if del_res.is_err() {
                return Err("img-standby: deleting file with retained Standby image failed");
            }
            memory::pfn::check()?;
        }
        Ok(())
    });

    drop(proc_ref);
    memory::pagefile::close_idle_pagefiles();
    if res.is_ok() && memory::pagefile::stats().count != 0 {
        return Err("pagefile did not close cleanly after all swap slots were freed");
    }
    res
}

fn run_fsrtl(r: &mut Report, _info: &BootInfo) {
    #[cfg(not(target_arch = "x86_64"))]
    {
        r.skip("fat.fsrtl", format_args!("x86-64 only"));
    }
    #[cfg(target_arch = "x86_64")]
    {
        crate::test::keeps_what_it_started();
        if crate::loader::boot_file("fastfat.sys").is_none() {
            r.skip_rest(format_args!("module fastfat.sys not provided"));
            return;
        }
        if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
            r.fail("fat.fsrtl", format_args!("{why}"));
            return;
        }
        r.check("fat.fsrtl", fsrtl_proof);
    }
}

#[cfg(target_arch = "x86_64")]
fn fsrtl_proof() -> Result<(), &'static str> {
    use crate::kcore::{thread, wait};
    use crate::syscall::zw;
    use core::ffi::c_void;
    use core::mem::MaybeUninit;
    use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};
    use nk_ntabi::io::{IO_STATUS_BLOCK, UNICODE_STRING};
    use nk_ntabi::ke::KEVENT;
    use nk_ntabi::ob::OBJECT_ATTRIBUTES;

    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_SHARE_RW: u32 = 0x0003;
    const FILE_OPEN: u32 = 1;
    const FILE_OVERWRITE_IF: u32 = 5;
    const FILE_DIRECTORY_FILE: u32 = 0x0001;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0020;
    const FILE_NON_DIRECTORY_FILE: u32 = 0x0040;
    const OBJ_CASE_INSENSITIVE: u32 = 0x0040;
    const OBJ_KERNEL_HANDLE: u32 = 0x0200;
    const FSCTL_REQUEST_OPLOCK_LEVEL_1: u32 = 0x0009_0000;
    const FSCTL_OPLOCK_BREAK_ACK_NO_2: u32 = 0x0009_0050;
    const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0001;

    let open_nt = |path: &str,
                   access: u32,
                   share: u32,
                   disp: u32,
                   opts: u32|
     -> Result<*mut c_void, NTSTATUS> {
        let mut wide: alloc::vec::Vec<u16> = path.encode_utf16().collect();
        let mut us = UNICODE_STRING {
            Length: (wide.len() * 2) as u16,
            MaximumLength: (wide.len() * 2) as u16,
            Buffer: wide.as_mut_ptr(),
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw mut us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        let mut h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel-mode parameters.
        let st = unsafe {
            zw::ZwCreateFile(
                &raw mut h,
                access,
                &raw const oa,
                &raw mut iosb,
                core::ptr::null(),
                0x80, // FILE_ATTRIBUTE_NORMAL
                share,
                disp,
                opts,
                core::ptr::null_mut(),
                0,
            )
        };
        if nt_error(st) {
            Err(st)
        } else {
            Ok(h.as_raw())
        }
    };

    let make_event = || -> Result<*mut c_void, &'static str> {
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: core::ptr::null_mut(),
            Attributes: OBJ_KERNEL_HANDLE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut eh = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel-mode parameters.
        let st = unsafe { zw::ZwCreateEvent(&raw mut eh, 0x001F_0003, &raw const oa, 0, 0) };
        if st != STATUS_SUCCESS {
            return Err("ZwCreateEvent failed");
        }
        Ok(eh.as_raw())
    };

    // --- 1. Live fastfat.sys Oplock Level 1 grant -> break -> ack ---
    let h_op1 = open_nt(
        "\\??\\C:\\OPLOCK.TXT",
        FILE_READ_DATA | FILE_WRITE_DATA,
        FILE_SHARE_RW,
        FILE_OVERWRITE_IF,
        FILE_NON_DIRECTORY_FILE, // async!
    )
    .map_err(|_| "failed to create C:\\OPLOCK.TXT")?;
    let ev_op1 = make_event()?;
    let mut iosb_op1 = IO_STATUS_BLOCK {
        Status: STATUS_PENDING,
        Information: 0,
    };
    // SAFETY: valid async handle, event, and IOSB kept alive until completion.
    let st_req = unsafe {
        zw::ZwFsControlFile(
            nk_ntabi::ob::Handle::from_raw(h_op1),
            nk_ntabi::ob::Handle::from_raw(ev_op1),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut iosb_op1,
            FSCTL_REQUEST_OPLOCK_LEVEL_1,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    if st_req != STATUS_PENDING {
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(ev_op1));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_op1));
        return Err("FSCTL_REQUEST_OPLOCK_LEVEL_1 did not pend on fastfat.sys");
    }

    // Spawn helper thread that opens C:\OPLOCK.TXT (triggering Level 1 break!).
    static OP_HELPER_ST: AtomicI32 = AtomicI32::new(-1);
    static OP_HELPER_DONE: AtomicU32 = AtomicU32::new(0);
    OP_HELPER_ST.store(-1, Ordering::Release);
    OP_HELPER_DONE.store(0, Ordering::Release);

    fn oplock_breaker(_arg: usize) {
        let mut wide: alloc::vec::Vec<u16> = "\\??\\C:\\OPLOCK.TXT".encode_utf16().collect();
        let mut us = UNICODE_STRING {
            Length: (wide.len() * 2) as u16,
            MaximumLength: (wide.len() * 2) as u16,
            Buffer: wide.as_mut_ptr(),
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw mut us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        let mut h2 = nk_ntabi::ob::Handle::NULL;
        // SAFETY: kernel-mode ZwCreateFile.
        let st = unsafe {
            zw::ZwCreateFile(
                &raw mut h2,
                FILE_READ_DATA | SYNCHRONIZE,
                &raw const oa,
                &raw mut iosb,
                core::ptr::null(),
                0x80,
                FILE_SHARE_RW,
                FILE_OPEN,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
                core::ptr::null_mut(),
                0,
            )
        };
        if !nt_error(st) && !h2.is_null() {
            let _ = zw::ZwClose(h2);
        }
        OP_HELPER_ST.store(st, Ordering::Release);
        OP_HELPER_DONE.store(1, Ordering::Release);
    }

    let threads_before = thread::count();
    let op_tref = thread::create_referenced(oplock_breaker, 0, 8, thread::ANYWHERE)
        .map_err(|_| "failed to spawn oplock breaker thread")?;
    let timeout = -50_000_000i64; // 5 seconds
    // SAFETY: wait for oplock break completion event.
    let st_w = unsafe {
        zw::ZwWaitForSingleObject(
            nk_ntabi::ob::Handle::from_raw(ev_op1),
            0,
            &raw const timeout,
        )
    };
    if st_w != STATUS_SUCCESS || iosb_op1.Status != STATUS_SUCCESS {
        return Err("oplock Level 1 break did not fire when second open arrived");
    }
    // Acknowledge break to None so breaker thread unblocks!
    let ev_ack = make_event()?;
    let mut iosb_ack = IO_STATUS_BLOCK {
        Status: STATUS_PENDING,
        Information: 0,
    };
    // SAFETY: valid async ack FSCTL.
    let st_ack = unsafe {
        zw::ZwFsControlFile(
            nk_ntabi::ob::Handle::from_raw(h_op1),
            nk_ntabi::ob::Handle::from_raw(ev_ack),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut iosb_ack,
            FSCTL_OPLOCK_BREAK_ACK_NO_2,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    if st_ack == STATUS_PENDING {
        // SAFETY: wait for ack completion.
        let _ = unsafe {
            zw::ZwWaitForSingleObject(
                nk_ntabi::ob::Handle::from_raw(ev_ack),
                0,
                &raw const timeout,
            )
        };
    }
    // Wait for breaker thread to finish cleanly.
    // SAFETY: `op_tref` holds a live reference from `create_referenced`.
    unsafe {
        wait::wait(Some(op_tref.cast()), None);
        crate::object::object::dereference(op_tref.cast());
    }
    thread::settle(threads_before);
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(ev_ack));
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(ev_op1));
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_op1));
    if OP_HELPER_ST.load(Ordering::Acquire) != STATUS_SUCCESS {
        return Err("oplock breaker open did not succeed after ack");
    }

    // --- 2. Live fastfat.sys Directory Change Notification ---
    let h_dir = open_nt(
        "\\??\\C:\\",
        FILE_READ_DATA,
        FILE_SHARE_RW,
        FILE_OPEN,
        FILE_DIRECTORY_FILE, // async!
    )
    .map_err(|_| "failed to open C:\\ directory handle")?;
    let ev_dir = make_event()?;
    let mut iosb_dir = IO_STATUS_BLOCK {
        Status: STATUS_PENDING,
        Information: 0,
    };
    let mut notify_buf = vec![0u8; 1024];
    // SAFETY: valid async directory handle, event, IOSB, and buffer.
    let st_nd = unsafe {
        zw::ZwNotifyChangeDirectoryFile(
            nk_ntabi::ob::Handle::from_raw(h_dir),
            nk_ntabi::ob::Handle::from_raw(ev_dir),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut iosb_dir,
            notify_buf.as_mut_ptr().cast(),
            notify_buf.len() as u32,
            FILE_NOTIFY_CHANGE_FILE_NAME,
            0,
        )
    };
    if st_nd != STATUS_PENDING {
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(ev_dir));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_dir));
        return Err("ZwNotifyChangeDirectoryFile did not pend on fastfat.sys");
    }
    // Create a file inside C:\ to trigger `FsRtlNotifyFullReportChange`!
    let h_new = open_nt(
        "\\??\\C:\\NOTIFYME.TXT",
        FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
        FILE_SHARE_RW,
        FILE_OVERWRITE_IF,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
    )
    .map_err(|_| "failed to create C:\\NOTIFYME.TXT")?;
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_new));
    // SAFETY: wait for directory notification event.
    let st_dw = unsafe {
        zw::ZwWaitForSingleObject(
            nk_ntabi::ob::Handle::from_raw(ev_dir),
            0,
            &raw const timeout,
        )
    };
    // Close directory watch & event (triggers `FsRtlNotifyCleanup`).
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(ev_dir));
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_dir));
    if st_dw != STATUS_SUCCESS || iosb_dir.Status != STATUS_SUCCESS || iosb_dir.Information < 12 {
        return Err("directory change notification did not complete on file creation");
    }
    let action = u32::from_le_bytes([notify_buf[4], notify_buf[5], notify_buf[6], notify_buf[7]]);
    let name_len =
        u32::from_le_bytes([notify_buf[8], notify_buf[9], notify_buf[10], notify_buf[11]]) as usize;
    if action != 1 || name_len == 0 || 12 + name_len > iosb_dir.Information {
        return Err("FILE_NOTIFY_INFORMATION action or filename length invalid");
    }

    // 2b. Cancel a pending directory-change notify IRP via `ZwCancelIoFile`
    // (completing & freeing the IRP), then trigger both `FsRtlNotifyFullReportChange`
    // and `FsRtlNotifyCleanup` on the same watch to prove the cancelled IRP was
    // atomically unlinked before completion (no use-after-free).
    let h_dir2 = open_nt(
        "\\??\\C:\\",
        FILE_READ_DATA,
        FILE_SHARE_RW,
        FILE_OPEN,
        FILE_DIRECTORY_FILE,
    )
    .map_err(|_| "failed to open C:\\ directory handle for cancel test")?;
    let ev_dir2 = make_event()?;
    let mut iosb_dir2 = IO_STATUS_BLOCK {
        Status: STATUS_PENDING,
        Information: 0,
    };
    let mut notify_buf2 = vec![0u8; 512];
    // SAFETY: valid async directory handle, event, IOSB, and buffer.
    let st_nd2 = unsafe {
        zw::ZwNotifyChangeDirectoryFile(
            nk_ntabi::ob::Handle::from_raw(h_dir2),
            nk_ntabi::ob::Handle::from_raw(ev_dir2),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut iosb_dir2,
            notify_buf2.as_mut_ptr().cast(),
            notify_buf2.len() as u32,
            FILE_NOTIFY_CHANGE_FILE_NAME | 0x10,
            0,
        )
    };
    if st_nd2 != STATUS_PENDING {
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(ev_dir2));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_dir2));
        return Err("ZwNotifyChangeDirectoryFile (cancel test) did not pend");
    }
    let mut iosb_cancel = IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    // SAFETY: valid directory handle and local IOSB.
    let st_cancel =
        unsafe { zw::ZwCancelIoFile(nk_ntabi::ob::Handle::from_raw(h_dir2), &raw mut iosb_cancel) };
    // SAFETY: wait for cancelled notify IRP completion.
    let st_cw = unsafe {
        zw::ZwWaitForSingleObject(
            nk_ntabi::ob::Handle::from_raw(ev_dir2),
            0,
            &raw const timeout,
        )
    };
    if st_cancel != STATUS_SUCCESS
        || st_cw != STATUS_SUCCESS
        || iosb_dir2.Status != nk_ntabi::status::STATUS_CANCELLED
    {
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(ev_dir2));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_dir2));
        return Err("cancelled directory notify IRP did not complete with STATUS_CANCELLED");
    }
    // Trigger a directory change while the watch still exists after IRP cancel/free,
    // then close `h_dir2` to run `FsRtlNotifyCleanup` (leaving disk contents identical).
    let h_after = open_nt(
        "\\??\\C:\\NOTIFYME.TXT",
        FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
        FILE_SHARE_RW,
        FILE_OVERWRITE_IF,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
    )
    .map_err(|_| "failed to overwrite C:\\NOTIFYME.TXT after notify cancel")?;
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_after));
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(ev_dir2));
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_dir2));

    // 2c. Scatter/gather I/O validation & single-IRP round-trip:
    // - zero-length request with invalid handle must fail (not skip validation)
    // - byte_offset + length overflow must fail before touching disk
    // - 2-page non-contiguous gather-write + scatter-read round-trip on async handle
    {
        let mut sg_iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        let dummy_seg: [u64; 1] = [0x1000];
        // SAFETY: invalid handle with valid local IOSB and dummy segment array.
        let st_bad_h = unsafe {
            zw::ZwReadFileScatter(
                nk_ntabi::ob::Handle::from_raw(core::ptr::without_provenance_mut(0xDEAD)),
                nk_ntabi::ob::Handle::NULL,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut sg_iosb,
                dummy_seg.as_ptr().cast(),
                0,
                core::ptr::null(),
                core::ptr::null(),
            )
        };
        if st_bad_h != nk_ntabi::status::STATUS_INVALID_HANDLE {
            return Err("ZwReadFileScatter(len=0) did not validate invalid handle");
        }
        let ovf_off: i64 = i64::MAX - 2048;
        // SAFETY: overflowing byte offset with valid local IOSB and segment array.
        let st_ovf = unsafe {
            zw::ZwWriteFileGather(
                nk_ntabi::ob::Handle::from_raw(core::ptr::without_provenance_mut(0xDEAD)),
                nk_ntabi::ob::Handle::NULL,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut sg_iosb,
                dummy_seg.as_ptr().cast(),
                4096,
                &raw const ovf_off,
                core::ptr::null(),
            )
        };
        if st_ovf != STATUS_INVALID_PARAMETER {
            return Err("ZwWriteFileGather did not reject byte_offset + length overflow");
        }

        // Live 2-page non-contiguous gather-write & scatter-read on C:\NOTIFYME.TXT
        // using two separately allocated page-aligned buffers and an async handle.
        let tag = u32::from_le_bytes(*b"NkSg");
        let mut p0_blk = crate::memory::pool::PoolBlock::try_alloc_zeroed(4096, tag)
            .map_err(|_| "out of pool for scatter/gather test")?;
        let mut p1_blk = crate::memory::pool::PoolBlock::try_alloc_zeroed(4096, tag)
            .map_err(|_| "out of pool for scatter/gather test")?;
        let mut r0_blk = crate::memory::pool::PoolBlock::try_alloc_zeroed(4096, tag)
            .map_err(|_| "out of pool for scatter/gather test")?;
        let mut r1_blk = crate::memory::pool::PoolBlock::try_alloc_zeroed(4096, tag)
            .map_err(|_| "out of pool for scatter/gather test")?;
        let (p0, p1, r0, r1) = (
            p0_blk.as_mut_ptr(),
            p1_blk.as_mut_ptr(),
            r0_blk.as_mut_ptr(),
            r1_blk.as_mut_ptr(),
        );
        // SAFETY: page-aligned 4096-byte pool allocations (`size == 4096` is page-aligned).
        unsafe {
            core::slice::from_raw_parts_mut(p0, 4096).fill(0x3C);
            core::slice::from_raw_parts_mut(p1, 4096).fill(0xC3);
        }
        let sg_res = (|| -> Result<(), &'static str> {
            let h_sg = open_nt(
                "\\??\\C:\\NOTIFYME.TXT",
                FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                FILE_SHARE_RW,
                FILE_OVERWRITE_IF,
                FILE_NON_DIRECTORY_FILE | 0x0000_0008, // async + FILE_NO_INTERMEDIATE_BUFFERING
            )
            .map_err(|_| "failed to open C:\\NOTIFYME.TXT for scatter/gather")?;
            let ev_sg = make_event()?;
            let w_segs: [u64; 2] = [p0.expose_provenance() as u64, p1.expose_provenance() as u64];
            let r_segs: [u64; 2] = [r0.expose_provenance() as u64, r1.expose_provenance() as u64];
            let off0 = 0i64;
            let mut w_iosb = IO_STATUS_BLOCK {
                Status: STATUS_PENDING,
                Information: 0,
            };
            // SAFETY: valid async handle, event, IOSB, and 2 page-aligned segments.
            let st_w = unsafe {
                zw::ZwWriteFileGather(
                    nk_ntabi::ob::Handle::from_raw(h_sg),
                    nk_ntabi::ob::Handle::from_raw(ev_sg),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    &raw mut w_iosb,
                    w_segs.as_ptr().cast(),
                    8192,
                    &raw const off0,
                    core::ptr::null(),
                )
            };
            if st_w == STATUS_PENDING {
                // SAFETY: wait for gather-write completion.
                let _ = unsafe {
                    zw::ZwWaitForSingleObject(
                        nk_ntabi::ob::Handle::from_raw(ev_sg),
                        0,
                        &raw const timeout,
                    )
                };
            }
            let mut r_iosb = IO_STATUS_BLOCK {
                Status: STATUS_PENDING,
                Information: 0,
            };
            // SAFETY: valid async handle, event, IOSB, and 2 page-aligned segments.
            let st_r = unsafe {
                zw::ZwReadFileScatter(
                    nk_ntabi::ob::Handle::from_raw(h_sg),
                    nk_ntabi::ob::Handle::from_raw(ev_sg),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    &raw mut r_iosb,
                    r_segs.as_ptr().cast(),
                    8192,
                    &raw const off0,
                    core::ptr::null(),
                )
            };
            if st_r == STATUS_PENDING {
                // SAFETY: wait for scatter-read completion.
                let _ = unsafe {
                    zw::ZwWaitForSingleObject(
                        nk_ntabi::ob::Handle::from_raw(ev_sg),
                        0,
                        &raw const timeout,
                    )
                };
            }
            let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(ev_sg));
            let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_sg));
            if (!nt_success(st_w) && st_w != STATUS_PENDING)
                || !nt_success(w_iosb.Status)
                || w_iosb.Information != 8192
            {
                return Err("ZwWriteFileGather 2-page single-IRP write failed");
            }
            if (!nt_success(st_r) && st_r != STATUS_PENDING)
                || !nt_success(r_iosb.Status)
                || r_iosb.Information != 8192
            {
                return Err("ZwReadFileScatter 2-page single-IRP read failed");
            }
            // SAFETY: `r0` and `r1` are live 4096-byte buffers.
            let ok_data = unsafe {
                core::slice::from_raw_parts(r0, 4096)
                    .iter()
                    .all(|&b| b == 0x3C)
                    && core::slice::from_raw_parts(r1, 4096)
                        .iter()
                        .all(|&b| b == 0xC3)
            };
            if !ok_data {
                return Err("scatter/gather round-trip payload mismatch");
            }
            // Truncate NOTIFYME.TXT back to 0 bytes so `fat-fsrtl` offline check matches.
            let h_tr = open_nt(
                "\\??\\C:\\NOTIFYME.TXT",
                FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                FILE_SHARE_RW,
                FILE_OVERWRITE_IF,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
            )
            .map_err(|_| "failed to reset C:\\NOTIFYME.TXT after scatter/gather")?;
            let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_tr));
            Ok(())
        })();
        sg_res?;
        drop((p0_blk, p1_blk, r0_blk, r1_blk));
    }

    // --- 3. Live fastfat.sys Blocking Byte-Range Lock wait + unlock wakeup ---
    let h_l1 = open_nt(
        "\\??\\C:\\OPLOCK.TXT",
        FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
        FILE_SHARE_RW,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
    )
    .map_err(|_| "failed to open C:\\OPLOCK.TXT for lock test (h1)")?;
    let mut iosb_l = IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    let off0 = 0i64;
    let len64 = 64i64;
    // Acquire exclusive lock [0, 64) on h_l1 (FailImmediately = true).
    // SAFETY: valid kernel pointers.
    let st_l1 = unsafe {
        zw::ZwLockFile(
            nk_ntabi::ob::Handle::from_raw(h_l1),
            nk_ntabi::ob::Handle::NULL,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut iosb_l,
            &raw const off0,
            &raw const len64,
            1,
            1, // FailImmediately = true
            1, // Exclusive = true
        )
    };
    if st_l1 != STATUS_SUCCESS {
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_l1));
        return Err("initial exclusive ZwLockFile failed on fastfat.sys");
    }

    static LOCK_WAITER_GOT: AtomicU32 = AtomicU32::new(0);
    static LOCK_WAITER_ST: AtomicI32 = AtomicI32::new(-1);
    LOCK_WAITER_GOT.store(0, Ordering::Release);
    LOCK_WAITER_ST.store(-1, Ordering::Release);

    fn lock_waiter(_arg: usize) {
        let mut wide: alloc::vec::Vec<u16> = "\\??\\C:\\OPLOCK.TXT".encode_utf16().collect();
        let mut us = UNICODE_STRING {
            Length: (wide.len() * 2) as u16,
            MaximumLength: (wide.len() * 2) as u16,
            Buffer: wide.as_mut_ptr(),
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw mut us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        let mut h2 = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel ZwCreateFile.
        let st_o = unsafe {
            zw::ZwCreateFile(
                &raw mut h2,
                FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                &raw const oa,
                &raw mut iosb,
                core::ptr::null(),
                0x80,
                FILE_SHARE_RW,
                FILE_OPEN,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
                core::ptr::null_mut(),
                0,
            )
        };
        if nt_error(st_o) {
            LOCK_WAITER_ST.store(st_o, Ordering::Release);
            LOCK_WAITER_GOT.store(1, Ordering::Release);
            return;
        }
        let off = 0i64;
        let len = 64i64;
        // Blocking exclusive lock (FailImmediately = 0) -> waits until h_l1 unlocks!
        // SAFETY: valid kernel ZwLockFile.
        let st_l = unsafe {
            zw::ZwLockFile(
                h2,
                nk_ntabi::ob::Handle::NULL,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut iosb,
                &raw const off,
                &raw const len,
                2,
                0, // FailImmediately = false (blocking!)
                1, // Exclusive = true
            )
        };
        if st_l == STATUS_SUCCESS {
            // SAFETY: unlock our range before closing.
            unsafe {
                let _ = zw::ZwUnlockFile(h2, &raw mut iosb, &raw const off, &raw const len, 2);
            }
        }
        let _ = zw::ZwClose(h2);
        LOCK_WAITER_ST.store(st_l, Ordering::Release);
        LOCK_WAITER_GOT.store(1, Ordering::Release);
    }

    let lock_threads_before = thread::count();
    let lock_tref = thread::create_referenced(lock_waiter, 0, 8, thread::ANYWHERE)
        .map_err(|_| "failed to spawn blocking lock waiter thread")?;
    // Give waiter thread a moment to enter the wait queue, then verify it is still blocked.
    for _ in 0..8 {
        thread::yield_now();
    }
    if LOCK_WAITER_GOT.load(Ordering::Acquire) != 0 {
        // SAFETY: `lock_tref` is a live referenced thread.
        unsafe {
            wait::wait(Some(lock_tref.cast()), None);
            crate::object::object::dereference(lock_tref.cast());
        }
        thread::settle(lock_threads_before);
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_l1));
        return Err("blocking ZwLockFile returned before conflicting holder unlocked");
    }
    // Unlock [0, 64) on h_l1 -> promotes & wakes lock_waiter!
    // SAFETY: valid kernel ZwUnlockFile.
    let st_u = unsafe {
        zw::ZwUnlockFile(
            nk_ntabi::ob::Handle::from_raw(h_l1),
            &raw mut iosb_l,
            &raw const off0,
            &raw const len64,
            1,
        )
    };
    // SAFETY: `lock_tref` is a live referenced thread.
    unsafe {
        wait::wait(Some(lock_tref.cast()), None);
        crate::object::object::dereference(lock_tref.cast());
    }
    thread::settle(lock_threads_before);
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(h_l1));
    if st_u != STATUS_SUCCESS || LOCK_WAITER_ST.load(Ordering::Acquire) != STATUS_SUCCESS {
        return Err("blocking ZwLockFile did not wake and succeed on unlock");
    }

    // --- 4. Dedicated stack-overflow worker threads + >32 KiB callout stack ---
    static OVERFLOW_SEEN: AtomicU32 = AtomicU32::new(0);
    OVERFLOW_SEEN.store(0, Ordering::Release);
    /// Stack-overflow worker test callback.
    ///
    /// # Safety
    /// `ev` is a live `KEVENT`.
    unsafe extern "C" fn overflow_cb(ctx: *mut c_void, ev: *mut KEVENT) {
        OVERFLOW_SEEN.fetch_add(ctx.addr() as u32, Ordering::AcqRel);
        // SAFETY: caller's stack event stays live until signalled.
        unsafe { wait::set_event_raw(ev, 1) };
    }
    let mut ev1 = MaybeUninit::<KEVENT>::zeroed();
    let mut ev2 = MaybeUninit::<KEVENT>::zeroed();
    // SAFETY: stack events waited on before returning.
    unsafe {
        wait::init_event_raw(
            ev1.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        );
        wait::init_event_raw(
            ev2.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        );
        crate::fsrtl::exports::FsRtlPostStackOverflow(
            core::ptr::without_provenance_mut(1),
            ev1.as_mut_ptr(),
            overflow_cb,
        );
        crate::fsrtl::exports::FsRtlPostPagingFileStackOverflow(
            core::ptr::without_provenance_mut(2),
            ev2.as_mut_ptr(),
            overflow_cb,
        );
        wait::wait(Some(ev1.as_mut_ptr().cast()), None);
        wait::wait(Some(ev2.as_mut_ptr().cast()), None);
    }
    if OVERFLOW_SEEN.load(Ordering::Acquire) != 3 {
        return Err("FsRtlPost{,PagingFile}StackOverflow did not run both callbacks");
    }

    // Verify KeAllocateCalloutStackEx + >32 KiB (64 KiB) callout stack expansion.
    static CALLOUT_SPAN: AtomicUsize = AtomicUsize::new(0);
    CALLOUT_SPAN.store(0, Ordering::Release);
    /// Large-stack callout test callback.
    ///
    /// # Safety
    /// Invoked on an expanded kernel stack segment.
    unsafe extern "C" fn big_stack_cb(_param: *mut c_void) {
        let (mut lo, mut hi) = (0usize, 0usize);
        // SAFETY: valid locals.
        unsafe { crate::io::exports::IoGetStackLimits(&raw mut lo, &raw mut hi) };
        CALLOUT_SPAN.store(hi.saturating_sub(lo), Ordering::Release);
    }
    let mut callout_ctx: *mut c_void = core::ptr::null_mut();
    // SAFETY: valid out pointer.
    let st_cs =
        unsafe { crate::kcore::exports::KeAllocateCalloutStackEx(1, 1, 0, &raw mut callout_ctx) };
    if st_cs != STATUS_SUCCESS || callout_ctx.is_null() {
        return Err("KeAllocateCalloutStackEx(large, 1) failed");
    }
    // SAFETY: valid callout routine and pre-allocated large callout pool.
    // Call twice (including at DISPATCH_LEVEL) to prove the single pre-allocated
    // segment is returned to `CalloutStackPool` after each callout instead of
    // being destroyed on first use.
    let st_ex1 = unsafe {
        crate::kcore::exports::KeExpandKernelStackAndCalloutEx(
            big_stack_cb,
            core::ptr::null_mut(),
            0x10000, // 64 KiB (> 32 KiB default kernel stack!)
            1,
            callout_ctx,
        )
    };
    let span1 = CALLOUT_SPAN.swap(0, Ordering::AcqRel);
    // SAFETY: raise to DISPATCH_LEVEL briefly and invoke twice on the same
    // pre-allocated 1-segment pool (wait = 0).
    let (st_ex2, st_ex3) = unsafe {
        let old = crate::kcore::exports::KfRaiseIrql(crate::kcore::irql::DISPATCH_LEVEL);
        let s2 = crate::kcore::exports::KeExpandKernelStackAndCalloutEx(
            big_stack_cb,
            core::ptr::null_mut(),
            0x10000,
            0,
            callout_ctx,
        );
        let s3 = crate::kcore::exports::KeExpandKernelStackAndCalloutEx(
            big_stack_cb,
            core::ptr::null_mut(),
            0x10000,
            0,
            callout_ctx,
        );
        crate::kcore::exports::KeLowerIrql(old);
        (s2, s3)
    };
    // SAFETY: free callout stack pool.
    unsafe { crate::kcore::exports::KeFreeCalloutStack(callout_ctx) };
    if st_ex1 != STATUS_SUCCESS
        || st_ex2 != STATUS_SUCCESS
        || st_ex3 != STATUS_SUCCESS
        || span1 < 0x10000
        || CALLOUT_SPAN.load(Ordering::Acquire) < 0x10000
    {
        return Err(
            "KeExpandKernelStackAndCalloutEx(64 KiB) failed or did not recycle pool segment",
        );
    }

    Ok(())
}

fn run_fsrec(r: &mut Report, _info: &BootInfo) {
    #[cfg(not(target_arch = "x86_64"))]
    {
        r.skip("fat.fsrec", format_args!("x86-64 only"));
    }
    #[cfg(target_arch = "x86_64")]
    {
        crate::test::keeps_what_it_started();
        if crate::loader::boot_file("fs_rec.sys").is_none()
            || crate::loader::boot_file("fastfat.sys").is_none()
        {
            r.skip_rest(format_args!("fs_rec.sys or fastfat.sys not provided"));
            return;
        }
        if !crate::io::service::running("Fs_Rec") {
            r.fail(
                "fat.fsrec",
                format_args!("fs_rec.sys did not start at boot"),
            );
            return;
        }
        if crate::io::service::running("Fastfat") {
            r.fail(
                "fat.fsrec",
                format_args!("fastfat.sys was already running before first volume open"),
            );
            return;
        }
        if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
            r.fail("fat.fsrec", format_args!("{why}"));
            return;
        }
        r.check("fat.fsrec", fsrec_proof);
    }
}

#[cfg(target_arch = "x86_64")]
fn fsrec_proof() -> Result<(), &'static str> {
    use nk_ntabi::io::{
        FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, IO_STATUS_BLOCK,
        UNICODE_STRING,
    };
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const OBJ_KERNEL_HANDLE: u32 = 0x200;

    // Opening C:\hello.txt must trigger fs_rec.sys recognition ->
    // IRP_MN_LOAD_FILE_SYSTEM -> ZwLoadDriver(Fastfat) -> fastfat mount.
    let mut handle = nk_ntabi::ob::Handle::NULL;
    let mut iosb = IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    let path: alloc::vec::Vec<u16> = "\\??\\C:\\hello.txt".encode_utf16().collect();
    let mut us = UNICODE_STRING {
        Length: (path.len() * 2) as u16,
        MaximumLength: (path.len() * 2) as u16,
        Buffer: path.as_ptr().cast_mut(),
    };
    let oa = nk_ntabi::ob::OBJECT_ATTRIBUTES {
        Length: size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &raw mut us,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    // SAFETY: valid kernel-mode open parameters.
    let st = unsafe {
        crate::syscall::zw::ZwCreateFile(
            &raw mut handle,
            READ,
            &raw const oa,
            &raw mut iosb,
            core::ptr::null(),
            0,
            SHARE_READ_WRITE,
            FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
            core::ptr::null(),
            0,
        )
    };
    if !nt_success(st) {
        return Err("open of C:\\hello.txt via fs_rec.sys failed");
    }
    let mut buf = [0u8; 64];
    let mut read_iosb = IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    // SAFETY: valid kernel buffer and handle.
    let rst = unsafe {
        crate::syscall::zw::ZwReadFile(
            handle,
            nk_ntabi::ob::Handle::NULL,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut read_iosb,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            core::ptr::null(),
            core::ptr::null(),
        )
    };
    let _ = crate::syscall::zw::ZwClose(handle);
    if !nt_success(rst) || read_iosb.Information == 0 {
        return Err("read of C:\\hello.txt after fs_rec demand-load failed");
    }
    if !crate::io::service::running("Fastfat") {
        return Err("fastfat.sys is still not running after fs_rec mount");
    }
    if &buf[..read_iosb.Information] != b"NK reads FAT\r\n" {
        return Err("unexpected contents of C:\\hello.txt");
    }
    Ok(())
}

fn run_clfs_ktm(r: &mut Report, _info: &BootInfo) {
    #[cfg(not(target_arch = "x86_64"))]
    {
        r.skip("fat.clfs_ktm", format_args!("x86-64 only"));
    }
    #[cfg(target_arch = "x86_64")]
    {
        crate::test::keeps_what_it_started();
        if crate::loader::boot_file("clfs.sys").is_none()
            || crate::loader::boot_file("fltmgr.sys").is_none()
        {
            r.skip_rest(format_args!("clfs.sys or fltmgr.sys not provided"));
            return;
        }
        if !crate::io::service::running("CLFS") {
            r.fail(
                "fat.clfs_ktm",
                format_args!("clfs.sys did not start at boot"),
            );
            return;
        }
        if !crate::io::service::running("FltMgr") {
            r.fail(
                "fat.clfs_ktm",
                format_args!("fltmgr.sys did not start at boot"),
            );
            return;
        }
        if let Err(why) = super::volumes::arrives("\\GLOBAL??\\C:") {
            r.fail("fat.clfs_ktm", format_args!("{why}"));
            return;
        }
        r.check("fat.clfs_ktm", clfs_ktm_proof);
    }
}

#[cfg(target_arch = "x86_64")]
fn clfs_ktm_proof() -> Result<(), &'static str> {
    use crate::lib::transaction::state::{
        Outcome, TRANSACTION_NOTIFY_COMMIT, TRANSACTION_NOTIFY_LAST_RECOVER,
        TRANSACTION_NOTIFY_PREPARE, TRANSACTION_NOTIFY_PREPREPARE, TRANSACTION_NOTIFY_ROLLBACK,
    };
    use crate::object::object;
    use crate::syscall::zw;
    use crate::transaction;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicU32, Ordering};
    use nk_ntabi::etw::GUID;
    use nk_ntabi::ob::OBJECT_ATTRIBUTES;

    const OBJ_KERNEL_HANDLE: u32 = 0x200;
    const ALL_ACCESS: u32 = 0x001F_003F;
    const FULL_MASK: u32 = TRANSACTION_NOTIFY_PREPREPARE
        | TRANSACTION_NOTIFY_PREPARE
        | TRANSACTION_NOTIFY_COMMIT
        | TRANSACTION_NOTIFY_ROLLBACK;

    static SEEN_MASK: AtomicU32 = AtomicU32::new(0);
    static ABORT_ON_PREPARE: AtomicU32 = AtomicU32::new(0);
    SEEN_MASK.store(0, Ordering::Release);
    ABORT_ON_PREPARE.store(0, Ordering::Release);

    /// # Safety
    /// Invoked by KTM during 2PC commit/rollback/recovery.
    unsafe extern "C" fn rm_callback(
        en_obj: *mut transaction::Enlistment,
        _rm_ctx: *mut c_void,
        _tx_ctx: *mut c_void,
        notif: u32,
        vclock: *mut i64,
        _arg_len: u32,
        _arg: *mut c_void,
    ) -> NTSTATUS {
        SEEN_MASK.fetch_or(notif, Ordering::AcqRel);
        // SAFETY: `en_obj` is a live `EN_TYPE` object for non-recovery callbacks.
        unsafe {
            match notif {
                TRANSACTION_NOTIFY_PREPREPARE => {
                    transaction::exports::TmPrePrepareComplete(en_obj, vclock)
                }
                TRANSACTION_NOTIFY_PREPARE => {
                    if ABORT_ON_PREPARE.load(Ordering::Acquire) != 0 {
                        transaction::exports::TmRollbackEnlistment(en_obj, vclock)
                    } else {
                        transaction::exports::TmPrepareComplete(en_obj, vclock)
                    }
                }
                TRANSACTION_NOTIFY_COMMIT => transaction::exports::TmCommitComplete(en_obj, vclock),
                TRANSACTION_NOTIFY_ROLLBACK => {
                    transaction::exports::TmRollbackComplete(en_obj, vclock)
                }
                _ => STATUS_SUCCESS,
            }
        }
    }

    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: core::ptr::null_mut(),
        Attributes: OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };

    // 1. Create and recover Transaction Manager + Resource Manager with callback.
    let mut tm_h = nk_ntabi::ob::Handle::NULL;
    // SAFETY: valid kernel pointers.
    let st = unsafe {
        zw::ZwCreateTransactionManager(
            &raw mut tm_h,
            ALL_ACCESS,
            &raw const oa,
            core::ptr::null(),
            1, // TRANSACTION_MANAGER_VOLATILE
            0,
        )
    };
    if !nt_success(st) {
        return Err("ZwCreateTransactionManager failed");
    }
    if !nt_success(zw::ZwRecoverTransactionManager(tm_h)) {
        let _ = zw::ZwClose(tm_h);
        return Err("ZwRecoverTransactionManager failed");
    }
    let mut rm_h = nk_ntabi::ob::Handle::NULL;
    // SAFETY: valid kernel pointers.
    let st = unsafe {
        zw::ZwCreateResourceManager(
            &raw mut rm_h,
            ALL_ACCESS,
            tm_h,
            core::ptr::null(),
            &raw const oa,
            1,
            core::ptr::null(),
        )
    };
    if !nt_success(st) {
        let _ = zw::ZwClose(tm_h);
        return Err("ZwCreateResourceManager failed");
    }
    let mut rm_obj = core::ptr::null_mut();
    // SAFETY: valid RM handle.
    let st = unsafe {
        crate::object::exports::ObReferenceObjectByHandle(
            rm_h,
            0,
            &raw const object::RM_TYPE,
            0,
            &raw mut rm_obj,
            core::ptr::null_mut(),
        )
    };
    if !nt_success(st) {
        let _ = zw::ZwClose(rm_h);
        let _ = zw::ZwClose(tm_h);
        return Err("ObReferenceObjectByHandle(RM) failed");
    }
    // SAFETY: `rm_obj` is live.
    let en_cb_st = unsafe {
        transaction::exports::TmEnableCallbacks(
            rm_obj.cast(),
            Some(rm_callback),
            core::ptr::without_provenance_mut(0xBEEF),
        )
    };
    // SAFETY: `rm_obj` is live.
    let rec_st = unsafe { transaction::exports::TmRecoverResourceManager(rm_obj.cast()) };
    if !nt_success(en_cb_st)
        || !nt_success(rec_st)
        || (SEEN_MASK.load(Ordering::Acquire) & TRANSACTION_NOTIFY_LAST_RECOVER) == 0
    {
        // SAFETY: release ref.
        unsafe { object::dereference(rm_obj.cast()) };
        let _ = zw::ZwClose(rm_h);
        let _ = zw::ZwClose(tm_h);
        return Err("TmEnableCallbacks / TmRecoverResourceManager failed");
    }

    // 2. Full 2PC commit transaction.
    SEEN_MASK.store(0, Ordering::Release);
    let mut tx_h = nk_ntabi::ob::Handle::NULL;
    // SAFETY: valid kernel pointers.
    let st = unsafe {
        zw::ZwCreateTransaction(
            &raw mut tx_h,
            ALL_ACCESS,
            &raw const oa,
            core::ptr::null(),
            tm_h,
            0,
            0,
            0,
            core::ptr::null(),
            core::ptr::null(),
        )
    };
    if !nt_success(st) {
        // SAFETY: release ref.
        unsafe { object::dereference(rm_obj.cast()) };
        let _ = zw::ZwClose(rm_h);
        let _ = zw::ZwClose(tm_h);
        return Err("ZwCreateTransaction failed");
    }
    let mut tx_obj = core::ptr::null_mut();
    // SAFETY: valid TX handle.
    let _ = unsafe {
        crate::object::exports::ObReferenceObjectByHandle(
            tx_h,
            0,
            &raw const object::TX_TYPE,
            0,
            &raw mut tx_obj,
            core::ptr::null_mut(),
        )
    };
    let mut tx_guid = GUID {
        Data1: 0,
        Data2: 0,
        Data3: 0,
        Data4: [0; 8],
    };
    // SAFETY: `tx_obj` is live.
    unsafe { transaction::exports::TmGetTransactionId(tx_obj.cast(), &raw mut tx_guid) };
    // SAFETY: `tx_obj` is live.
    let active_before = unsafe { transaction::exports::TmIsTransactionActive(tx_obj.cast()) };
    let mut en_h = core::ptr::null_mut();
    // SAFETY: `rm_obj` and `tx_obj` are live.
    let st = unsafe {
        transaction::exports::TmCreateEnlistment(
            &raw mut en_h,
            0,
            ALL_ACCESS,
            &raw const oa,
            rm_obj.cast(),
            tx_obj.cast(),
            0,
            FULL_MASK,
            core::ptr::without_provenance_mut(0xCAFE),
        )
    };
    if !nt_success(st) || active_before != 1 {
        // SAFETY: release refs.
        unsafe {
            object::dereference(tx_obj.cast());
            object::dereference(rm_obj.cast());
        }
        let _ = zw::ZwClose(tx_h);
        let _ = zw::ZwClose(rm_h);
        let _ = zw::ZwClose(tm_h);
        return Err("TmCreateEnlistment failed");
    }
    let commit_st = zw::ZwCommitTransaction(tx_h, 1);
    let mut basic = [0u8; 24];
    let mut ret_len = 0u32;
    // SAFETY: query `TransactionBasicInformation`.
    let qst = unsafe {
        zw::ZwQueryInformationTransaction(
            tx_h,
            0,
            basic.as_mut_ptr().cast(),
            basic.len() as u32,
            &raw mut ret_len,
        )
    };
    let outcome = u32::from_le_bytes([basic[20], basic[21], basic[22], basic[23]]);
    let got_mask = SEEN_MASK.load(Ordering::Acquire);
    // SAFETY: drop `tx_obj` ref and close tx/en handles.
    unsafe { object::dereference(tx_obj.cast()) };
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en_h));
    let _ = zw::ZwClose(tx_h);
    let want_commit_mask =
        TRANSACTION_NOTIFY_PREPREPARE | TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT;
    if !nt_success(commit_st)
        || !nt_success(qst)
        || outcome != Outcome::Committed as u32
        || (got_mask & want_commit_mask) != want_commit_mask
    {
        // SAFETY: release ref.
        unsafe { object::dereference(rm_obj.cast()) };
        let _ = zw::ZwClose(rm_h);
        let _ = zw::ZwClose(tm_h);
        return Err("2PC commit sequence or outcome mismatch");
    }

    // 3. Vote-abort during PREPARE -> TransactionOutcome == Aborted.
    SEEN_MASK.store(0, Ordering::Release);
    ABORT_ON_PREPARE.store(1, Ordering::Release);
    let mut tx2_h = nk_ntabi::ob::Handle::NULL;
    // SAFETY: valid kernel pointers.
    let st = unsafe {
        zw::ZwCreateTransaction(
            &raw mut tx2_h,
            ALL_ACCESS,
            &raw const oa,
            core::ptr::null(),
            tm_h,
            0,
            0,
            0,
            core::ptr::null(),
            core::ptr::null(),
        )
    };
    if !nt_success(st) {
        // SAFETY: release ref.
        unsafe { object::dereference(rm_obj.cast()) };
        let _ = zw::ZwClose(rm_h);
        let _ = zw::ZwClose(tm_h);
        return Err("ZwCreateTransaction #2 failed");
    }
    let mut tx2_obj = core::ptr::null_mut();
    // SAFETY: valid handle.
    let _ = unsafe {
        crate::object::exports::ObReferenceObjectByHandle(
            tx2_h,
            0,
            &raw const object::TX_TYPE,
            0,
            &raw mut tx2_obj,
            core::ptr::null_mut(),
        )
    };
    let mut en2_h = core::ptr::null_mut();
    // SAFETY: live objects.
    let _ = unsafe {
        transaction::exports::TmCreateEnlistment(
            &raw mut en2_h,
            0,
            ALL_ACCESS,
            &raw const oa,
            rm_obj.cast(),
            tx2_obj.cast(),
            0,
            FULL_MASK,
            core::ptr::without_provenance_mut(0xD00D),
        )
    };
    let abort_st = zw::ZwCommitTransaction(tx2_h, 1);
    let mut basic2 = [0u8; 24];
    // SAFETY: query outcome.
    let _ = unsafe {
        zw::ZwQueryInformationTransaction(
            tx2_h,
            0,
            basic2.as_mut_ptr().cast(),
            basic2.len() as u32,
            &raw mut ret_len,
        )
    };
    let outcome2 = u32::from_le_bytes([basic2[20], basic2[21], basic2[22], basic2[23]]);
    // SAFETY: clean up all refs and handles.
    unsafe {
        object::dereference(tx2_obj.cast());
        object::dereference(rm_obj.cast());
    }
    let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en2_h));
    let _ = zw::ZwClose(tx2_h);
    let _ = zw::ZwClose(rm_h);
    let _ = zw::ZwClose(tm_h);

    if abort_st != STATUS_TRANSACTION_ALREADY_ABORTED || outcome2 != Outcome::Aborted as u32 {
        return Err("2PC vote-abort did not report Aborted outcome");
    }

    // 4. Persistent disk-backed KTM WAL recovery across a real `fastfat.sys`
    //    dismount/remount of `C:\KTM.BLF`, plus `NtSetInformationTransaction`
    //    and freeze/thaw checks.
    {
        static PERSIST_RM_GUID: GUID = GUID {
            Data1: 0x4E4B_544D,
            Data2: 0x0001,
            Data3: 0x0002,
            Data4: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80],
        };
        static SKIP_COMMIT_COMPLETE: AtomicU32 = AtomicU32::new(0);
        static READONLY_ON_PREPARE: AtomicU32 = AtomicU32::new(0);
        static RECOVER_COMMIT_MATCH: AtomicU32 = AtomicU32::new(0);
        static RECOVER_ROLLBACK_MATCH: AtomicU32 = AtomicU32::new(0);
        static RECOVER_FORGOT_LEAK: AtomicU32 = AtomicU32::new(0);
        static RECOVER_READONLY_LEAK: AtomicU32 = AtomicU32::new(0);
        static RECOVER_LAST_SEEN: AtomicU32 = AtomicU32::new(0);
        static COMMIT_DELIVERED: AtomicU32 = AtomicU32::new(0);

        /// # Safety
        /// Invoked by KTM during 2PC commit/rollback/recovery with valid pointers.
        unsafe extern "C" fn persist_rm_cb(
            enlistment: *mut transaction::Enlistment,
            _rm_ctx: *mut core::ffi::c_void,
            _tx_ctx: *mut core::ffi::c_void,
            notification: u32,
            tm_virtual_clock: *mut i64,
            arg_len: u32,
            arg: *mut core::ffi::c_void,
        ) -> i32 {
            if notification == TRANSACTION_NOTIFY_LAST_RECOVER {
                if enlistment.is_null() {
                    RECOVER_LAST_SEEN.fetch_add(1, Ordering::AcqRel);
                }
                return STATUS_SUCCESS;
            }
            if !arg.is_null() && arg_len > 0 {
                // Recovery notification replayed from disk by `TmRecoverResourceManager`
                // must deliver a live materialized `EN_TYPE` recovery enlistment so RMs
                // can invoke `TmCommitComplete` / `TmRollbackComplete` directly on it.
                if enlistment.is_null() {
                    return STATUS_INVALID_PARAMETER;
                }
                // SAFETY: kernel buffer owned by `TmRecoverResourceManager` for callback duration.
                let payload =
                    unsafe { core::slice::from_raw_parts(arg.cast::<u8>(), arg_len as usize) };
                if notification == TRANSACTION_NOTIFY_COMMIT && payload == b"ktm-txA-commit" {
                    // SAFETY: materialized recovery enlistment object from KTM.
                    if nt_success(unsafe {
                        transaction::exports::TmCommitComplete(enlistment, tm_virtual_clock)
                    }) {
                        RECOVER_COMMIT_MATCH.fetch_add(1, Ordering::AcqRel);
                    }
                } else if notification == TRANSACTION_NOTIFY_ROLLBACK
                    && payload == b"ktm-txB-indoubt"
                {
                    // SAFETY: materialized recovery enlistment object from KTM.
                    if nt_success(unsafe {
                        transaction::exports::TmRollbackComplete(enlistment, tm_virtual_clock)
                    }) {
                        RECOVER_ROLLBACK_MATCH.fetch_add(1, Ordering::AcqRel);
                    }
                } else if payload == b"ktm-txC-forgotten" {
                    RECOVER_FORGOT_LEAK.fetch_add(1, Ordering::AcqRel);
                } else if payload == b"ktm-txD-readonly" {
                    RECOVER_READONLY_LEAK.fetch_add(1, Ordering::AcqRel);
                }
                return STATUS_SUCCESS;
            }
            // SAFETY: live enlistment object from KTM dispatch.
            unsafe {
                match notification {
                    TRANSACTION_NOTIFY_PREPREPARE => {
                        let _ = transaction::exports::TmPrePrepareComplete(
                            enlistment,
                            tm_virtual_clock,
                        );
                    }
                    TRANSACTION_NOTIFY_PREPARE => {
                        if READONLY_ON_PREPARE.load(Ordering::Acquire) != 0 {
                            let _ = transaction::exports::TmReadOnlyEnlistment(
                                enlistment,
                                tm_virtual_clock,
                            );
                        } else {
                            let _ = transaction::exports::TmPrepareComplete(
                                enlistment,
                                tm_virtual_clock,
                            );
                        }
                    }
                    TRANSACTION_NOTIFY_COMMIT => {
                        COMMIT_DELIVERED.fetch_add(1, Ordering::AcqRel);
                        if SKIP_COMMIT_COMPLETE.load(Ordering::Acquire) == 0 {
                            let _ = transaction::exports::TmCommitComplete(
                                enlistment,
                                tm_virtual_clock,
                            );
                        }
                    }
                    TRANSACTION_NOTIFY_ROLLBACK => {
                        let _ =
                            transaction::exports::TmRollbackComplete(enlistment, tm_virtual_clock);
                    }
                    _ => {}
                }
            }
            STATUS_SUCCESS
        }

        let log_w: alloc::vec::Vec<u16> = "\\??\\C:\\KTM.BLF".encode_utf16().collect();
        let log_us = nk_ntabi::io::UNICODE_STRING {
            Length: (log_w.len() * 2) as u16,
            MaximumLength: (log_w.len() * 2) as u16,
            Buffer: log_w.as_ptr().cast_mut(),
        };
        let mut ptm_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers; create non-volatile TM with disk log path.
        let st_ptm = unsafe {
            zw::ZwCreateTransactionManager(
                &raw mut ptm_h,
                ALL_ACCESS,
                &raw const oa,
                &raw const log_us,
                0, // persistent (non-volatile)
                0,
            )
        };
        if !nt_success(st_ptm) {
            return Err("ZwCreateTransactionManager (persistent) failed");
        }
        // Before recovery, a persistent TM is offline and must reject new transactions.
        let mut offline_tx_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        let st_offline_tx = unsafe {
            zw::ZwCreateTransaction(
                &raw mut offline_tx_h,
                ALL_ACCESS,
                &raw const oa,
                core::ptr::null(),
                ptm_h,
                0,
                0,
                0,
                core::ptr::null(),
                core::ptr::null(),
            )
        };
        if st_offline_tx != nk_ntabi::status::STATUS_TRANSACTIONMANAGER_NOT_ONLINE {
            if nt_success(st_offline_tx) {
                let _ = zw::ZwClose(offline_tx_h);
            }
            let _ = zw::ZwClose(ptm_h);
            return Err("unrecovered persistent TM allowed ZwCreateTransaction");
        }
        let st_rec_init = zw::ZwRecoverTransactionManager(ptm_h);
        let st_set_tm =
            // SAFETY: valid handle.
            unsafe { zw::ZwSetInformationTransactionManager(ptm_h, 0, core::ptr::null(), 0) };
        if !nt_success(st_rec_init) {
            let _ = zw::ZwClose(ptm_h);
            return Err("persistent ZwRecoverTransactionManager (initial) failed");
        }
        if st_set_tm != nk_ntabi::status::STATUS_NOT_IMPLEMENTED {
            let _ = zw::ZwClose(ptm_h);
            return Err("ZwSetInformationTransactionManager returned fake success");
        }
        let mut prm_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers with explicit persistent RM GUID.
        let st_prm = unsafe {
            zw::ZwCreateResourceManager(
                &raw mut prm_h,
                ALL_ACCESS,
                ptm_h,
                &raw const PERSIST_RM_GUID,
                &raw const oa,
                0,
                core::ptr::null(),
            )
        };
        if !nt_success(st_prm) {
            let _ = zw::ZwClose(ptm_h);
            return Err("ZwCreateResourceManager (persistent) failed");
        }
        let mut prm_obj = core::ptr::null_mut();
        // SAFETY: valid handle.
        let _ = unsafe {
            crate::object::exports::ObReferenceObjectByHandle(
                prm_h,
                0,
                &raw const object::RM_TYPE,
                0,
                &raw mut prm_obj,
                core::ptr::null_mut(),
            )
        };
        // SAFETY: live RM object.
        let _ = unsafe {
            transaction::exports::TmEnableCallbacks(
                prm_obj.cast(),
                Some(persist_rm_cb),
                core::ptr::null_mut(),
            )
        };
        // SAFETY: live RM object.
        let _ = unsafe { transaction::exports::TmRecoverResourceManager(prm_obj.cast()) };

        // Helper to create a transaction, enlist `prm_obj`, and persist recovery_info.
        let make_tx_en = |payload: &[u8]| -> Result<
            (*mut core::ffi::c_void, *mut core::ffi::c_void),
            &'static str,
        > {
            let mut txh = nk_ntabi::ob::Handle::NULL;
            // SAFETY: valid kernel pointers.
            if !nt_success(unsafe {
                zw::ZwCreateTransaction(
                    &raw mut txh,
                    ALL_ACCESS,
                    &raw const oa,
                    core::ptr::null(),
                    ptm_h,
                    0,
                    0,
                    0,
                    core::ptr::null(),
                    core::ptr::null(),
                )
            }) {
                return Err("persistent ZwCreateTransaction failed");
            }
            let mut tx_obj = core::ptr::null_mut();
            // SAFETY: valid handle.
            let _ = unsafe {
                crate::object::exports::ObReferenceObjectByHandle(
                    txh,
                    0,
                    &raw const object::TX_TYPE,
                    0,
                    &raw mut tx_obj,
                    core::ptr::null_mut(),
                )
            };
            let mut enh = core::ptr::null_mut();
            // SAFETY: live RM and TX objects.
            let st_en = unsafe {
                transaction::exports::TmCreateEnlistment(
                    &raw mut enh,
                    0,
                    ALL_ACCESS,
                    &raw const oa,
                    prm_obj.cast(),
                    tx_obj.cast(),
                    0,
                    FULL_MASK,
                    core::ptr::null_mut(),
                )
            };
            // SAFETY: drop temporary TX object ref.
            unsafe { object::dereference(tx_obj.cast()) };
            if !nt_success(st_en) {
                let _ = zw::ZwClose(txh);
                return Err("persistent TmCreateEnlistment failed");
            }
            // SAFETY: valid enlistment handle and recovery payload.
            let st_info = unsafe {
                zw::ZwSetInformationEnlistment(
                    nk_ntabi::ob::Handle::from_raw(enh),
                    1, // EnlistmentRecoveryInformation
                    payload.as_ptr().cast(),
                    payload.len() as u32,
                )
            };
            if !nt_success(st_info) {
                let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(enh));
                let _ = zw::ZwClose(txh);
                return Err("ZwSetInformationEnlistment(recovery) failed");
            }
            Ok((txh.as_raw(), enh))
        };

        // TX_A: committed on WAL, intentionally NOT calling TmCommitComplete (simulates crash).
        SKIP_COMMIT_COMPLETE.store(1, Ordering::Release);
        let (tx_a, en_a) = make_tx_en(b"ktm-txA-commit")?;
        let _ = zw::ZwCommitTransaction(nk_ntabi::ob::Handle::from_raw(tx_a), 0);

        // TX_B: enlisted & in-doubt (no commit record -> must replay as ROLLBACK).
        let (tx_b, en_b) = make_tx_en(b"ktm-txB-indoubt")?;

        // TX_C: committed AND forgotten (TmCommitComplete writes Forget -> must NOT replay).
        SKIP_COMMIT_COMPLETE.store(0, Ordering::Release);
        READONLY_ON_PREPARE.store(0, Ordering::Release);
        let (tx_c, en_c) = make_tx_en(b"ktm-txC-forgotten")?;
        let st_c = zw::ZwCommitTransaction(nk_ntabi::ob::Handle::from_raw(tx_c), 1);

        // TX_D: marks enlistment read-only during PREPARE -> must log Forget and NOT replay.
        READONLY_ON_PREPARE.store(1, Ordering::Release);
        let (tx_d, en_d) = make_tx_en(b"ktm-txD-readonly")?;
        let st_d = zw::ZwCommitTransaction(nk_ntabi::ob::Handle::from_raw(tx_d), 1);
        READONLY_ON_PREPARE.store(0, Ordering::Release);

        // Tear down all pre-crash handles and object refs.
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en_d));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(tx_d));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en_c));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(tx_c));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en_b));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(tx_b));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en_a));
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(tx_a));
        // SAFETY: drop RM ref.
        unsafe { object::dereference(prm_obj.cast()) };
        let _ = zw::ZwClose(prm_h);
        let _ = zw::ZwClose(ptm_h);
        if !nt_success(st_c) || !nt_success(st_d) {
            return Err("persistent TX_C/TX_D commit failed");
        }

        // Verify `clfs.sys` materialized real physical BLF + container files on `C:`.
        for clfs_path in [
            "\\??\\C:\\KTM.BLF",
            "\\??\\C:\\KTM.cont0",
            "\\??\\C:\\KTM.cont1",
        ] {
            let check_req = OpenRequest {
                desired_access: 0x8000_0000 | 0x0010_0000, // GENERIC_READ | SYNCHRONIZE
                share_access: 0x7,
                disposition: 1,       // FILE_OPEN
                create_options: 0x20, // FILE_SYNCHRONOUS_IO_NONALERT
                ..OpenRequest::new(clfs_path)
            };
            let (h, _) =
                file::open(&check_req).map_err(|_| "clfs.sys did not create KTM BLF/containers")?;
            file::close(h);
        }

        // Force a real volume flush + lock + dismount of C: so fastfat.sys
        // drops its in-memory volume state and remounts fresh from AHCI disk.
        let mounts_before = crate::io::mount::mount_count();
        let vol_req = OpenRequest {
            desired_access: 0x8000_0000 | 0x4000_0000 | 0x0010_0000, // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
            share_access: 0x7,
            disposition: 1,       // FILE_OPEN
            create_options: 0x20, // FILE_SYNCHRONOUS_IO_NONALERT
            ..OpenRequest::new("\\??\\C:")
        };
        let (vol_h, _) = file::open(&vol_req).map_err(|_| "open C: for KTM remount failed")?;
        file::flush(vol_h).ok();
        let dm = file::fs_control(
            vol_h,
            0x0009_0020, /* FSCTL_DISMOUNT_VOLUME */
            &[],
            &mut [],
        );
        file::close(vol_h);
        if !matches!(dm, Ok(r) if nt_success(r.status)) {
            kprintln!("clfs-ktm: C: dismount={dm:?}");
            return Err("C: dismount before KTM recovery failed");
        }

        // Re-open persistent TM on freshly remounted C:\KTM.BLF and recover!
        RECOVER_COMMIT_MATCH.store(0, Ordering::Release);
        RECOVER_ROLLBACK_MATCH.store(0, Ordering::Release);
        RECOVER_FORGOT_LEAK.store(0, Ordering::Release);
        RECOVER_READONLY_LEAK.store(0, Ordering::Release);
        RECOVER_LAST_SEEN.store(0, Ordering::Release);

        let mut ptm2_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        if !nt_success(unsafe {
            zw::ZwCreateTransactionManager(
                &raw mut ptm2_h,
                ALL_ACCESS,
                &raw const oa,
                &raw const log_us,
                0,
                0,
            )
        }) {
            return Err("ZwCreateTransactionManager (recovery) failed");
        }
        let st_rec2 = zw::ZwRecoverTransactionManager(ptm2_h);
        let mounts_after = crate::io::mount::mount_count();
        let query_tm_lsn = |h: nk_ntabi::ob::Handle| -> (NTSTATUS, u64) {
            let mut lsn = 0u64;
            let mut ret = 0u32;
            // SAFETY: query `TransactionManagerRecoveryInformation` (class 4).
            let st = unsafe {
                zw::ZwQueryInformationTransactionManager(
                    h,
                    4,
                    (&raw mut lsn).cast(),
                    8,
                    &raw mut ret,
                )
            };
            (st, lsn)
        };
        let (st_qrec, rec_lsn) = query_tm_lsn(ptm2_h);
        if !nt_success(st_rec2)
            || !nt_success(st_qrec)
            || rec_lsn == 0
            || mounts_after <= mounts_before
        {
            let _ = zw::ZwClose(ptm2_h);
            return Err("persistent KTM log recovery across remount failed");
        }
        let mut prm2_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: create RM with same `PERSIST_RM_GUID` to receive replayed notifications.
        if !nt_success(unsafe {
            zw::ZwCreateResourceManager(
                &raw mut prm2_h,
                ALL_ACCESS,
                ptm2_h,
                &raw const PERSIST_RM_GUID,
                &raw const oa,
                0,
                core::ptr::null(),
            )
        }) {
            let _ = zw::ZwClose(ptm2_h);
            return Err("ZwCreateResourceManager (recovery) failed");
        }
        let mut prm2_obj = core::ptr::null_mut();
        // SAFETY: valid handle.
        let _ = unsafe {
            crate::object::exports::ObReferenceObjectByHandle(
                prm2_h,
                0,
                &raw const object::RM_TYPE,
                0,
                &raw mut prm2_obj,
                core::ptr::null_mut(),
            )
        };
        let close_ptm2 = || {
            // SAFETY: `prm2_obj` is a live reference acquired above; called once on exit.
            unsafe { object::dereference(prm2_obj.cast()) };
            let _ = zw::ZwClose(prm2_h);
            let _ = zw::ZwClose(ptm2_h);
        };
        // SAFETY: live RM object.
        let _ = unsafe {
            transaction::exports::TmEnableCallbacks(
                prm2_obj.cast(),
                Some(persist_rm_cb),
                core::ptr::null_mut(),
            )
        };
        // SAFETY: deliver recovered notifications + LAST_RECOVER.
        let st_rm_rec = unsafe { transaction::exports::TmRecoverResourceManager(prm2_obj.cast()) };
        if !nt_success(st_rm_rec)
            || RECOVER_COMMIT_MATCH.load(Ordering::Acquire) != 1
            || RECOVER_ROLLBACK_MATCH.load(Ordering::Acquire) != 1
            || RECOVER_FORGOT_LEAK.load(Ordering::Acquire) != 0
            || RECOVER_READONLY_LEAK.load(Ordering::Acquire) != 0
            || RECOVER_LAST_SEEN.load(Ordering::Acquire) != 1
        {
            close_ptm2();
            return Err("persistent KTM RM recovery notifications mismatch");
        }

        // `TmRecoverResourceManager` durably logs `Record::Forget` for each
        // completed recovery enlistment, advancing `log_offset` past `rec_lsn`.
        let (_, lsn_before_rf) = query_tm_lsn(ptm2_h);

        // Rollforward on an already-online TM must advance virtual_clock
        // without re-replaying the log, shrinking log_offset, or redelivering
        // already-drained recovery notifications.
        let target_clk: i64 = 9999;
        // SAFETY: valid handle and readable clock pointer.
        let st_rf = unsafe { zw::ZwRollforwardTransactionManager(ptm2_h, &raw const target_clk) };
        let mut basic_tm = [0u8; 24];
        let mut basic_ret = 0u32;
        // SAFETY: query `TransactionManagerBasicInformation` (class 0).
        let st_qbasic = unsafe {
            zw::ZwQueryInformationTransactionManager(
                ptm2_h,
                0,
                basic_tm.as_mut_ptr().cast(),
                basic_tm.len() as u32,
                &raw mut basic_ret,
            )
        };
        let got_clk = i64::from_le_bytes(basic_tm[16..24].try_into().unwrap_or([0; 8]));
        let (_, lsn_after_rf) = query_tm_lsn(ptm2_h);
        // SAFETY: second RM recovery must NOT redeliver already-recovered enlistments.
        let st_rm_rec2 = unsafe { transaction::exports::TmRecoverResourceManager(prm2_obj.cast()) };
        if !nt_success(st_rf)
            || !nt_success(st_qbasic)
            || got_clk < target_clk
            || lsn_before_rf <= rec_lsn
            || lsn_after_rf != lsn_before_rf
            || !nt_success(st_rm_rec2)
            || RECOVER_COMMIT_MATCH.load(Ordering::Acquire) != 1
            || RECOVER_ROLLBACK_MATCH.load(Ordering::Acquire) != 1
        {
            close_ptm2();
            return Err(
                "ZwRollforwardTransactionManager on online TM redelivered or corrupted state",
            );
        }

        // Durability failure check: create & enlist TX_E on `ptm2_h`, then
        // force-dismount `C:` while `ptm2_h` still holds its WAL file handle
        // open so the WAL Commit write fails with `STATUS_VOLUME_DISMOUNTED`.
        // KTM must fail the commit without delivering COMMIT to the RM and
        // without advancing `log_offset`.
        let mut tx_e = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        if !nt_success(unsafe {
            zw::ZwCreateTransaction(
                &raw mut tx_e,
                ALL_ACCESS,
                &raw const oa,
                core::ptr::null(),
                ptm2_h,
                0,
                0,
                0,
                core::ptr::null(),
                core::ptr::null(),
            )
        }) {
            close_ptm2();
            return Err("ZwCreateTransaction (TX_E) failed");
        }
        let mut tx_e_obj = core::ptr::null_mut();
        // SAFETY: valid handle.
        let _ = unsafe {
            crate::object::exports::ObReferenceObjectByHandle(
                tx_e,
                0,
                &raw const object::TX_TYPE,
                0,
                &raw mut tx_e_obj,
                core::ptr::null_mut(),
            )
        };
        let mut en_e = core::ptr::null_mut();
        // SAFETY: live RM and TX objects.
        let st_en_e = unsafe {
            transaction::exports::TmCreateEnlistment(
                &raw mut en_e,
                0,
                ALL_ACCESS,
                &raw const oa,
                prm2_obj.cast(),
                tx_e_obj.cast(),
                0,
                FULL_MASK,
                core::ptr::null_mut(),
            )
        };
        // SAFETY: drop temporary TX ref.
        unsafe { object::dereference(tx_e_obj.cast()) };
        if !nt_success(st_en_e) {
            let _ = zw::ZwClose(tx_e);
            close_ptm2();
            return Err("TmCreateEnlistment (TX_E) failed");
        }
        let (_, lsn_before_err) = query_tm_lsn(ptm2_h);
        let dismount_req = OpenRequest {
            desired_access: 0x8000_0000 | 0x4000_0000 | 0x0010_0000, // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
            share_access: 0x7,
            disposition: 1,       // FILE_OPEN
            create_options: 0x20, // FILE_SYNCHRONOUS_IO_NONALERT
            ..OpenRequest::new("\\??\\C:")
        };
        let (dm_vol_h, _) = file::open(&dismount_req).map_err(|_| {
            let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en_e));
            let _ = zw::ZwClose(tx_e);
            close_ptm2();
            "open C: for durability-failure dismount failed"
        })?;
        file::flush(dm_vol_h).ok();
        let dm_res = file::fs_control(
            dm_vol_h,
            0x0009_0020, /* FSCTL_DISMOUNT_VOLUME */
            &[],
            &mut [],
        );
        file::close(dm_vol_h);
        if !matches!(dm_res, Ok(r) if nt_success(r.status)) {
            let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en_e));
            let _ = zw::ZwClose(tx_e);
            close_ptm2();
            return Err("C: dismount for durability-failure test failed");
        }
        COMMIT_DELIVERED.store(0, Ordering::Release);
        let st_commit_err = zw::ZwCommitTransaction(tx_e, 1);
        let commit_delivered = COMMIT_DELIVERED.load(Ordering::Acquire);
        let (_, lsn_after_err) = query_tm_lsn(ptm2_h);
        // Record TX_E's enlistment GUID before closing so we can verify
        // polling + async crash recovery on `C:\KTM.BLF`.
        let mut en_e_basic = [0u8; 48];
        let mut en_e_ret = 0u32;
        // SAFETY: valid handle and writable buffer.
        let _ = unsafe {
            zw::ZwQueryInformationEnlistment(
                nk_ntabi::ob::Handle::from_raw(en_e),
                0, // EnlistmentBasicInformation
                en_e_basic.as_mut_ptr().cast(),
                en_e_basic.len() as u32,
                &raw mut en_e_ret,
            )
        };
        let en_e_guid = nk_ntabi::etw::GUID {
            Data1: u32::from_le_bytes(en_e_basic[0..4].try_into().unwrap_or([0; 4])),
            Data2: u16::from_le_bytes(en_e_basic[4..6].try_into().unwrap_or([0; 2])),
            Data3: u16::from_le_bytes(en_e_basic[6..8].try_into().unwrap_or([0; 2])),
            Data4: en_e_basic[8..16].try_into().unwrap_or([0; 8]),
        };
        let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en_e));
        let _ = zw::ZwClose(tx_e);
        close_ptm2();
        if nt_success(st_commit_err) || commit_delivered != 0 || lsn_after_err != lsn_before_err {
            return Err("KTM delivered commit or advanced LSN despite WAL write failure");
        }

        // Polling RM recovery must NOT write `Record::Forget` until the RM
        // calls `NtCommitComplete`/`NtRollbackComplete`, so a crash before
        // completion still replays TX_E on the next boot.
        let mut ptm3_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        if !nt_success(unsafe {
            zw::ZwCreateTransactionManager(
                &raw mut ptm3_h,
                ALL_ACCESS,
                &raw const oa,
                &raw const log_us,
                0,
                0,
            )
        }) {
            return Err("ZwCreateTransactionManager (ptm3) failed");
        }
        if !nt_success(zw::ZwRecoverTransactionManager(ptm3_h)) {
            let _ = zw::ZwClose(ptm3_h);
            return Err("ZwRecoverTransactionManager (ptm3) failed");
        }
        let (_, lsn3_before) = query_tm_lsn(ptm3_h);
        let mut prm3_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: polling RM (no callbacks registered).
        if !nt_success(unsafe {
            zw::ZwCreateResourceManager(
                &raw mut prm3_h,
                ALL_ACCESS,
                ptm3_h,
                &raw const PERSIST_RM_GUID,
                &raw const oa,
                0,
                core::ptr::null(),
            )
        }) {
            let _ = zw::ZwClose(ptm3_h);
            return Err("ZwCreateResourceManager (prm3) failed");
        }
        let st_poll_rec = zw::ZwRecoverResourceManager(prm3_h);
        let (_, lsn3_after) = query_tm_lsn(ptm3_h);
        let mut poll_en_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: polling RM must be able to open the recovered enlistment by GUID.
        let st_open_en = unsafe {
            zw::ZwOpenEnlistment(
                &raw mut poll_en_h,
                ALL_ACCESS,
                prm3_h,
                &raw const en_e_guid,
                &raw const oa,
            )
        };
        let mut poll_en_basic = [0u8; 48];
        let mut poll_en_ret = 0u32;
        let st_q_en = if nt_success(st_open_en) {
            // SAFETY: query basic info on a materialized recovery enlistment (`tx == null`).
            unsafe {
                zw::ZwQueryInformationEnlistment(
                    poll_en_h,
                    0,
                    poll_en_basic.as_mut_ptr().cast(),
                    poll_en_basic.len() as u32,
                    &raw mut poll_en_ret,
                )
            }
        } else {
            st_open_en
        };
        if !poll_en_h.is_null() {
            let _ = zw::ZwClose(poll_en_h);
        }
        // Close without calling `ZwRollbackComplete` to simulate crash before processing.
        let _ = zw::ZwClose(prm3_h);
        let _ = zw::ZwClose(ptm3_h);
        if !nt_success(st_poll_rec)
            || lsn3_after != lsn3_before
            || !nt_success(st_open_en)
            || !nt_success(st_q_en)
        {
            return Err(
                "polling RM recovery prematurely forgot WAL entry or failed enlistment open",
            );
        }

        // Async callback RM recovery (`STATUS_PENDING`): TX_E must still replay
        // (because the polling RM never completed it), must NOT write `Forget`
        // when the callback returns `STATUS_PENDING`, and MUST write `Forget`
        // once `TmRollbackComplete` is called asynchronously afterward.
        static ASYNC_EN_PTR: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0);
        ASYNC_EN_PTR.store(0, Ordering::Release);
        /// # Safety
        /// Called by KTM (`TmRecoverResourceManager`) with a live recovery enlistment object.
        unsafe extern "C" fn async_recover_cb(
            enlistment: *mut transaction::Enlistment,
            _rm_key: *mut core::ffi::c_void,
            _tx_key: *mut core::ffi::c_void,
            notification: u32,
            _vclock: *mut i64,
            _arg_len: u32,
            _arg: *mut core::ffi::c_void,
        ) -> NTSTATUS {
            if notification == TRANSACTION_NOTIFY_ROLLBACK && !enlistment.is_null() {
                // SAFETY: take a reference so we can complete asynchronously after callback returns.
                unsafe { object::reference(enlistment.cast()) };
                ASYNC_EN_PTR.store(enlistment.expose_provenance(), Ordering::Release);
                return nk_ntabi::status::STATUS_PENDING;
            }
            STATUS_SUCCESS
        }
        let mut ptm4_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        if !nt_success(unsafe {
            zw::ZwCreateTransactionManager(
                &raw mut ptm4_h,
                ALL_ACCESS,
                &raw const oa,
                &raw const log_us,
                0,
                0,
            )
        }) {
            return Err("ZwCreateTransactionManager (ptm4) failed");
        }
        if !nt_success(zw::ZwRecoverTransactionManager(ptm4_h)) {
            let _ = zw::ZwClose(ptm4_h);
            return Err("ZwRecoverTransactionManager (ptm4) failed");
        }
        let (_, lsn4_before) = query_tm_lsn(ptm4_h);
        let mut prm4_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        if !nt_success(unsafe {
            zw::ZwCreateResourceManager(
                &raw mut prm4_h,
                ALL_ACCESS,
                ptm4_h,
                &raw const PERSIST_RM_GUID,
                &raw const oa,
                0,
                core::ptr::null(),
            )
        }) {
            let _ = zw::ZwClose(ptm4_h);
            return Err("ZwCreateResourceManager (prm4) failed");
        }
        let mut prm4_obj = core::ptr::null_mut();
        // SAFETY: valid handle.
        let _ = unsafe {
            crate::object::exports::ObReferenceObjectByHandle(
                prm4_h,
                0,
                &raw const object::RM_TYPE,
                0,
                &raw mut prm4_obj,
                core::ptr::null_mut(),
            )
        };
        // SAFETY: register async recovery callback.
        let _ = unsafe {
            transaction::exports::TmEnableCallbacks(
                prm4_obj.cast(),
                Some(async_recover_cb),
                core::ptr::null_mut(),
            )
        };
        // SAFETY: deliver recovered TX_E to async callback.
        let st_async_rec =
            unsafe { transaction::exports::TmRecoverResourceManager(prm4_obj.cast()) };
        let (_, lsn4_mid) = query_tm_lsn(ptm4_h);
        let saved_en = core::ptr::with_exposed_provenance_mut::<transaction::Enlistment>(
            ASYNC_EN_PTR.load(Ordering::Acquire),
        );
        let st_async_done = if !saved_en.is_null() {
            // SAFETY: `saved_en` is pinned by the OB reference taken in `async_recover_cb`.
            let st =
                unsafe { transaction::exports::TmRollbackComplete(saved_en, core::ptr::null()) };
            // SAFETY: drop temporary reference taken in `async_recover_cb`.
            unsafe { object::dereference(saved_en.cast()) };
            st
        } else {
            nk_ntabi::status::STATUS_UNSUCCESSFUL
        };
        let (_, lsn4_after) = query_tm_lsn(ptm4_h);
        // SAFETY: release RM object ref.
        unsafe { object::dereference(prm4_obj.cast()) };
        let _ = zw::ZwClose(prm4_h);
        let _ = zw::ZwClose(ptm4_h);
        if !nt_success(st_async_rec)
            || saved_en.is_null()
            || lsn4_mid != lsn4_before
            || !nt_success(st_async_done)
            || lsn4_after <= lsn4_mid
        {
            return Err(
                "async callback RM recovery prematurely forgot WAL entry or failed completion",
            );
        }

        // Partial-materialization failure & retry test for `TmRecoverResourceManager`:
        // Log A has `(RM_A, EN_SHARED)`; Log B has `(RM_B, EN_FIRST)` and `(RM_B, EN_SHARED)`.
        // While RM_A holds `EN_SHARED` in `TM_REGISTRY.ens`, recovering RM_B must
        // materialize & deliver `EN_FIRST`, fail on `EN_SHARED` with
        // `STATUS_OBJECT_NAME_COLLISION` (no null enlistment, no `LAST_RECOVER`),
        // and preserve `EN_SHARED` in TM_B so a retry after RM_A closes delivers
        // ONLY `EN_SHARED` + `LAST_RECOVER` and returns `STATUS_SUCCESS`.
        {
            static RM_A_GUID: GUID = GUID {
                Data1: 0xAA01_0001,
                Data2: 0x1111,
                Data3: 0x2222,
                Data4: [1, 2, 3, 4, 5, 6, 7, 8],
            };
            static RM_B_GUID: GUID = GUID {
                Data1: 0xBB02_0002,
                Data2: 0x3333,
                Data3: 0x4444,
                Data4: [9, 10, 11, 12, 13, 14, 15, 16],
            };
            let guid_bytes = |g: &GUID| -> [u8; 16] {
                let mut out = [0u8; 16];
                out[0..4].copy_from_slice(&g.Data1.to_le_bytes());
                out[4..6].copy_from_slice(&g.Data2.to_le_bytes());
                out[6..8].copy_from_slice(&g.Data3.to_le_bytes());
                out[8..16].copy_from_slice(&g.Data4);
                out
            };
            let en_first = [0xE1u8; 16];
            let en_shared = [0xE2u8; 16];
            let tx_a = [0xA1u8; 16];
            let tx_b1 = [0xB1u8; 16];
            let tx_b2 = [0xB2u8; 16];

            let recs_a = [
                crate::lib::transaction::log::Record::Enlist {
                    rm_guid: guid_bytes(&RM_A_GUID),
                    tx_guid: tx_a,
                    en_guid: en_shared,
                    notification_mask: TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK,
                    recovery_info: b"A".to_vec(),
                },
                crate::lib::transaction::log::Record::Commit {
                    tx_guid: tx_a,
                    virtual_clock: 1,
                },
            ];
            let recs_b = [
                crate::lib::transaction::log::Record::Enlist {
                    rm_guid: guid_bytes(&RM_B_GUID),
                    tx_guid: tx_b1,
                    en_guid: en_first,
                    notification_mask: TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK,
                    recovery_info: b"B1".to_vec(),
                },
                crate::lib::transaction::log::Record::Commit {
                    tx_guid: tx_b1,
                    virtual_clock: 2,
                },
                crate::lib::transaction::log::Record::Enlist {
                    rm_guid: guid_bytes(&RM_B_GUID),
                    tx_guid: tx_b2,
                    en_guid: en_shared,
                    notification_mask: TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK,
                    recovery_info: b"B2".to_vec(),
                },
                crate::lib::transaction::log::Record::Commit {
                    tx_guid: tx_b2,
                    virtual_clock: 3,
                },
            ];

            let log_a_w: alloc::vec::Vec<u16> = "\\??\\C:\\KTMA.BLF".encode_utf16().collect();
            let log_b_w: alloc::vec::Vec<u16> = "\\??\\C:\\KTMB.BLF".encode_utf16().collect();
            let log_a_us = nk_ntabi::io::UNICODE_STRING {
                Length: (log_a_w.len() * 2) as u16,
                MaximumLength: (log_a_w.len() * 2) as u16,
                Buffer: log_a_w.as_ptr().cast_mut(),
            };
            let log_b_us = nk_ntabi::io::UNICODE_STRING {
                Length: (log_b_w.len() * 2) as u16,
                MaximumLength: (log_b_w.len() * 2) as u16,
                Buffer: log_b_w.as_ptr().cast_mut(),
            };

            let seed_clfs_wal = |path_w: &[u16],
                                 recs: &[crate::lib::transaction::log::Record]|
             -> Result<(), &'static str> {
                let (api, pin) = transaction::clfs::ClfsApi::resolve()
                    .ok_or("partial-fail test: clfs.sys exports unavailable")?;
                let (log, _, _) = transaction::clfs::ClfsLog::open(api, pin, None, path_w)
                    .map_err(|_| "partial-fail test: ClfsLog::open failed")?;
                for rec in recs {
                    let frame = crate::lib::transaction::log::encode_record(rec);
                    log.append_bytes(&frame)
                        .map_err(|_| "partial-fail test: ClfsLog::append_bytes failed")?;
                }
                Ok(())
            };
            seed_clfs_wal(&log_a_w, &recs_a)?;
            seed_clfs_wal(&log_b_w, &recs_b)?;

            static CB_GOOD: AtomicU32 = AtomicU32::new(0);
            static CB_NULL: AtomicU32 = AtomicU32::new(0);
            static CB_LAST: AtomicU32 = AtomicU32::new(0);
            static DEFERRED_EN: core::sync::atomic::AtomicPtr<transaction::Enlistment> =
                core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
            static UNWIND_RM: core::sync::atomic::AtomicPtr<transaction::ResourceManager> =
                core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
            static RAISE_ON_LAST: AtomicU32 = AtomicU32::new(0);
            CB_GOOD.store(0, Ordering::Release);
            CB_NULL.store(0, Ordering::Release);
            CB_LAST.store(0, Ordering::Release);
            DEFERRED_EN.store(core::ptr::null_mut(), Ordering::Release);
            UNWIND_RM.store(core::ptr::null_mut(), Ordering::Release);
            RAISE_ON_LAST.store(0, Ordering::Release);
            /// # Safety
            /// Called by `TmRecoverResourceManager`.
            unsafe extern "C" fn partial_fail_cb(
                enlistment: *mut transaction::Enlistment,
                _rm_key: *mut core::ffi::c_void,
                _tx_key: *mut core::ffi::c_void,
                notification: u32,
                vclock: *mut i64,
                _arg_len: u32,
                _arg: *mut core::ffi::c_void,
            ) -> NTSTATUS {
                if notification == TRANSACTION_NOTIFY_LAST_RECOVER {
                    CB_LAST.fetch_add(1, Ordering::AcqRel);
                    if RAISE_ON_LAST.load(Ordering::Acquire) != 0 {
                        super::except::raise(super::except::CODE as usize);
                    }
                } else if enlistment.is_null() {
                    CB_NULL.fetch_add(1, Ordering::AcqRel);
                } else {
                    let prev = CB_GOOD.fetch_add(1, Ordering::AcqRel);
                    // SAFETY: `enlistment` is a live recovery enlistment.
                    unsafe {
                        if prev == 0 {
                            // Keep the first recovered enlistment pending across the
                            // colliding second entry and the retry so `persisted_pins`
                            // must remain >= 1 until this enlistment is completed.
                            object::reference(enlistment.cast());
                            DEFERRED_EN.store(enlistment, Ordering::Release);
                            return nk_ntabi::status::STATUS_PENDING;
                        }
                        let _ = transaction::exports::TmCommitComplete(enlistment, vclock);
                    }
                }
                STATUS_SUCCESS
            }
            extern "C" fn recover_rm_trampoline(_: usize) {
                let rm = UNWIND_RM.load(Ordering::Acquire);
                // SAFETY: `rm` is a live `ResourceManager` pointer from the test.
                let _ = unsafe { transaction::exports::TmRecoverResourceManager(rm) };
            }

            // SAFETY: valid kernel handles and pointers throughout this test scope.
            let check_res: Result<(), &'static str> = unsafe {
                let mut tma_h = nk_ntabi::ob::Handle::NULL;
                let mut rma_h = nk_ntabi::ob::Handle::NULL;
                let mut tmb_h = nk_ntabi::ob::Handle::NULL;
                let mut rmb_h = nk_ntabi::ob::Handle::NULL;
                if !nt_success(zw::ZwCreateTransactionManager(
                    &raw mut tma_h,
                    ALL_ACCESS,
                    &raw const oa,
                    &raw const log_a_us,
                    0,
                    0,
                )) || !nt_success(zw::ZwRecoverTransactionManager(tma_h))
                    || !nt_success(zw::ZwCreateResourceManager(
                        &raw mut rma_h,
                        ALL_ACCESS,
                        tma_h,
                        &raw const RM_A_GUID,
                        &raw const oa,
                        0,
                        core::ptr::null(),
                    ))
                    || !nt_success(zw::ZwRecoverResourceManager(rma_h))
                {
                    if !rma_h.is_null() {
                        let _ = zw::ZwClose(rma_h);
                    }
                    if !tma_h.is_null() {
                        let _ = zw::ZwClose(tma_h);
                    }
                    return Err("partial-fail test: TM_A/RM_A recovery failed");
                }
                // `RM_A` (polling) now holds `en_shared` in `TM_REGISTRY.ens`.
                if !nt_success(zw::ZwCreateTransactionManager(
                    &raw mut tmb_h,
                    ALL_ACCESS,
                    &raw const oa,
                    &raw const log_b_us,
                    0,
                    0,
                )) || !nt_success(zw::ZwRecoverTransactionManager(tmb_h))
                    || !nt_success(zw::ZwCreateResourceManager(
                        &raw mut rmb_h,
                        ALL_ACCESS,
                        tmb_h,
                        &raw const RM_B_GUID,
                        &raw const oa,
                        0,
                        core::ptr::null(),
                    ))
                {
                    if !rmb_h.is_null() {
                        let _ = zw::ZwClose(rmb_h);
                    }
                    if !tmb_h.is_null() {
                        let _ = zw::ZwClose(tmb_h);
                    }
                    let _ = zw::ZwClose(rma_h);
                    let _ = zw::ZwClose(tma_h);
                    return Err("partial-fail test: TM_B/RM_B setup failed");
                }
                let mut tmb_obj = core::ptr::null_mut();
                let _ = crate::object::exports::ObReferenceObjectByHandle(
                    tmb_h,
                    0,
                    &raw const object::TM_TYPE,
                    0,
                    &raw mut tmb_obj,
                    core::ptr::null_mut(),
                );
                let mut rmb_obj = core::ptr::null_mut();
                let _ = crate::object::exports::ObReferenceObjectByHandle(
                    rmb_h,
                    0,
                    &raw const object::RM_TYPE,
                    0,
                    &raw mut rmb_obj,
                    core::ptr::null_mut(),
                );
                let _ = transaction::exports::TmEnableCallbacks(
                    rmb_obj.cast(),
                    Some(partial_fail_cb),
                    core::ptr::null_mut(),
                );
                let st_first = transaction::exports::TmRecoverResourceManager(rmb_obj.cast());
                let good_1 = CB_GOOD.load(Ordering::Acquire);
                let null_1 = CB_NULL.load(Ordering::Acquire);
                let last_1 = CB_LAST.load(Ordering::Acquire);
                let pins_after_first = (*tmb_obj.cast::<transaction::TransactionManager>())
                    .persisted_pins
                    .load(Ordering::Acquire);
                // Release RM_A so `en_shared` leaves `TM_REGISTRY.ens`, then retry RM_B.
                let _ = zw::ZwClose(rma_h);
                let _ = zw::ZwClose(tma_h);
                let st_retry = transaction::exports::TmRecoverResourceManager(rmb_obj.cast());
                let good_2 = CB_GOOD.load(Ordering::Acquire);
                let null_2 = CB_NULL.load(Ordering::Acquire);
                let last_2 = CB_LAST.load(Ordering::Acquire);
                // `en_b1` is still pending (unforgotten), so `persisted_pins`
                // must still be 1 (not double-decremented to 0 on failed materialize).
                let pins_after_retry = (*tmb_obj.cast::<transaction::TransactionManager>())
                    .persisted_pins
                    .load(Ordering::Acquire);
                // Now complete `en_b1` and confirm `persisted_pins` drops to 0.
                let en_ptr = DEFERRED_EN.swap(core::ptr::null_mut(), Ordering::AcqRel);
                if !en_ptr.is_null() {
                    let mut clk = 2i64;
                    let _ = transaction::exports::TmCommitComplete(en_ptr, &raw mut clk);
                    object::dereference(en_ptr.cast());
                }
                let pins_after_complete = (*tmb_obj.cast::<transaction::TransactionManager>())
                    .persisted_pins
                    .load(Ordering::Acquire);
                // An SEH unwind out of `invoke_rm_callback` in `TmRecoverResourceManager`
                // must not leak `rm_ref`.
                let ptr_before = object::pointer_count(rmb_obj.cast()).load(Ordering::Acquire);
                UNWIND_RM.store(rmb_obj.cast(), Ordering::Release);
                RAISE_ON_LAST.store(1, Ordering::Release);
                let raised = super::except::raises(recover_rm_trampoline, 0, super::except::CODE);
                RAISE_ON_LAST.store(0, Ordering::Release);
                UNWIND_RM.store(core::ptr::null_mut(), Ordering::Release);
                let ptr_after = object::pointer_count(rmb_obj.cast()).load(Ordering::Acquire);
                object::dereference(rmb_obj.cast());
                object::dereference(tmb_obj.cast());
                let _ = zw::ZwClose(rmb_h);
                let _ = zw::ZwClose(tmb_h);
                if st_first != nk_ntabi::status::STATUS_OBJECT_NAME_COLLISION
                    || good_1 != 1
                    || null_1 != 0
                    || last_1 != 0
                {
                    Err("TmRecoverResourceManager reported completion after skipping enlistment")
                } else if !nt_success(st_retry) || good_2 != 2 || null_2 != 0 || last_2 != 1 {
                    Err("TmRecoverResourceManager retry did not recover deferred enlistment")
                } else if pins_after_first != 1 || pins_after_retry != 1 {
                    Err(
                        "TmRecoverResourceManager double-decremented persisted_pins on materialize failure",
                    )
                } else if pins_after_complete != 0 {
                    Err(
                        "persisted_pins did not drop to 0 after final recovered enlistment completed",
                    )
                } else if raised.is_err() {
                    Err("TmRecoverResourceManager callback raise did not unwind")
                } else if ptr_after != ptr_before {
                    Err("TmRecoverResourceManager leaked rm_ref across callback SEH unwind")
                } else {
                    Ok(())
                }
            };
            check_res?;
        }

        // 5. Multiplexed BLF interleaving proof: TWO CLFS streams sharing one
        //    physical BLF (`C:\MIXED.BLF` + `MIXED.cont0`/`MIXED.cont1`):
        //    - Stream 1: KTM persistent TM on `LOG:\??\C:\MIXED::KTM`
        //    - Stream 2: independent RM client stream on `LOG:\??\C:\MIXED::RM`
        //    Interleave writes from both, dismount & remount `C:`, and verify
        //    both KTM 2PC recovery and exact RM client LSN-ordered replay.
        {
            static MUX_RM_GUID: GUID = GUID {
                Data1: 0x4D55_5831,
                Data2: 0xCAFE,
                Data3: 0xBEEF,
                Data4: [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18],
            };
            static MUX_SKIP_COMMIT: AtomicU32 = AtomicU32::new(0);
            static MUX_REC_COMMIT: AtomicU32 = AtomicU32::new(0);
            static MUX_REC_ROLLBACK: AtomicU32 = AtomicU32::new(0);
            static MUX_REC_LEAK: AtomicU32 = AtomicU32::new(0);
            static MUX_REC_LAST: AtomicU32 = AtomicU32::new(0);
            MUX_SKIP_COMMIT.store(0, Ordering::Release);
            MUX_REC_COMMIT.store(0, Ordering::Release);
            MUX_REC_ROLLBACK.store(0, Ordering::Release);
            MUX_REC_LEAK.store(0, Ordering::Release);
            MUX_REC_LAST.store(0, Ordering::Release);

            /// # Safety
            /// Invoked by KTM during multiplexed 2PC commit/rollback/recovery.
            unsafe extern "C" fn mux_rm_cb(
                enlistment: *mut transaction::Enlistment,
                _rm_ctx: *mut core::ffi::c_void,
                _tx_ctx: *mut core::ffi::c_void,
                notification: u32,
                tm_virtual_clock: *mut i64,
                arg_len: u32,
                arg: *mut core::ffi::c_void,
            ) -> NTSTATUS {
                if notification == TRANSACTION_NOTIFY_LAST_RECOVER {
                    if enlistment.is_null() {
                        MUX_REC_LAST.fetch_add(1, Ordering::AcqRel);
                    }
                    return STATUS_SUCCESS;
                }
                if !arg.is_null() && arg_len > 0 {
                    if enlistment.is_null() {
                        return STATUS_INVALID_PARAMETER;
                    }
                    // SAFETY: kernel buffer owned by `TmRecoverResourceManager` for callback duration.
                    let payload =
                        unsafe { core::slice::from_raw_parts(arg.cast::<u8>(), arg_len as usize) };
                    if notification == TRANSACTION_NOTIFY_COMMIT && payload == b"mux-tx1-commit" {
                        // SAFETY: live materialized recovery enlistment.
                        if nt_success(unsafe {
                            transaction::exports::TmCommitComplete(enlistment, tm_virtual_clock)
                        }) {
                            MUX_REC_COMMIT.fetch_add(1, Ordering::AcqRel);
                        }
                    } else if notification == TRANSACTION_NOTIFY_ROLLBACK
                        && payload == b"mux-tx2-indoubt"
                    {
                        // SAFETY: live materialized recovery enlistment.
                        if nt_success(unsafe {
                            transaction::exports::TmRollbackComplete(enlistment, tm_virtual_clock)
                        }) {
                            MUX_REC_ROLLBACK.fetch_add(1, Ordering::AcqRel);
                        }
                    } else {
                        MUX_REC_LEAK.fetch_add(1, Ordering::AcqRel);
                    }
                    return STATUS_SUCCESS;
                }
                // SAFETY: live enlistment object from KTM dispatch.
                unsafe {
                    match notification {
                        TRANSACTION_NOTIFY_PREPREPARE => {
                            let _ = transaction::exports::TmPrePrepareComplete(
                                enlistment,
                                tm_virtual_clock,
                            );
                        }
                        TRANSACTION_NOTIFY_PREPARE => {
                            let _ = transaction::exports::TmPrepareComplete(
                                enlistment,
                                tm_virtual_clock,
                            );
                        }
                        TRANSACTION_NOTIFY_COMMIT => {
                            if MUX_SKIP_COMMIT.load(Ordering::Acquire) == 0 {
                                let _ = transaction::exports::TmCommitComplete(
                                    enlistment,
                                    tm_virtual_clock,
                                );
                            }
                        }
                        TRANSACTION_NOTIFY_ROLLBACK => {
                            let _ = transaction::exports::TmRollbackComplete(
                                enlistment,
                                tm_virtual_clock,
                            );
                        }
                        _ => {}
                    }
                }
                STATUS_SUCCESS
            }

            let mux_ktm_w: alloc::vec::Vec<u16> =
                "LOG:\\??\\C:\\MIXED::KTM".encode_utf16().collect();
            let mux_rm_w: alloc::vec::Vec<u16> = "LOG:\\??\\C:\\MIXED::RM".encode_utf16().collect();
            let mux_ktm_us = nk_ntabi::io::UNICODE_STRING {
                Length: (mux_ktm_w.len() * 2) as u16,
                MaximumLength: (mux_ktm_w.len() * 2) as u16,
                Buffer: mux_ktm_w.as_ptr().cast_mut(),
            };

            let mut mtm_h = nk_ntabi::ob::Handle::NULL;
            let mut mrm_h = nk_ntabi::ob::Handle::NULL;
            let mut mrm_obj = core::ptr::null_mut();
            let rm_rec1 = b"RM-APP-REC-001:begin";
            let rm_rec2 = b"RM-APP-REC-002:mid";
            let rm_rec3 = b"RM-APP-REC-003:end";

            let open_mux_tm_rm = |tm_out: &mut nk_ntabi::ob::Handle,
                                  rm_out: &mut nk_ntabi::ob::Handle,
                                  rm_obj_out: &mut *mut c_void|
             -> bool {
                // SAFETY: valid kernel pointers and live KTM handles.
                unsafe {
                    nt_success(zw::ZwCreateTransactionManager(
                        tm_out,
                        ALL_ACCESS,
                        &raw const oa,
                        &raw const mux_ktm_us,
                        0,
                        0,
                    )) && nt_success(zw::ZwRecoverTransactionManager(*tm_out))
                        && nt_success(zw::ZwCreateResourceManager(
                            rm_out,
                            ALL_ACCESS,
                            *tm_out,
                            &raw const MUX_RM_GUID,
                            &raw const oa,
                            0,
                            core::ptr::null(),
                        ))
                        && nt_success(crate::object::exports::ObReferenceObjectByHandle(
                            *rm_out,
                            0,
                            &raw const object::RM_TYPE,
                            0,
                            rm_obj_out,
                            core::ptr::null_mut(),
                        ))
                        && nt_success(transaction::exports::TmEnableCallbacks(
                            (*rm_obj_out).cast(),
                            Some(mux_rm_cb),
                            core::ptr::null_mut(),
                        ))
                        && nt_success(transaction::exports::TmRecoverResourceManager(
                            (*rm_obj_out).cast(),
                        ))
                }
            };

            let (api1, pin1) = transaction::clfs::ClfsApi::resolve()
                .ok_or("mux CLFS test: clfs.sys exports unavailable")?;
            let (rm_stream, _, _) = transaction::clfs::ClfsLog::open(api1, pin1, None, &mux_rm_w)
                .map_err(|_| "mux CLFS test: open MIXED::RM stream failed")?;
            if !open_mux_tm_rm(&mut mtm_h, &mut mrm_h, &mut mrm_obj) {
                return Err("mux CLFS test: KTM TM/RM setup failed");
            }
            let make_mux_tx =
                |payload: &[u8]| -> Result<(nk_ntabi::ob::Handle, *mut c_void), &'static str> {
                    let mut txh = nk_ntabi::ob::Handle::NULL;
                    let mut tx_obj = core::ptr::null_mut();
                    let mut enh = core::ptr::null_mut();
                    // SAFETY: valid kernel handles and pointers for KTM enlist + recovery info.
                    let ok = unsafe {
                        let got =
                            nt_success(zw::ZwCreateTransaction(
                                &raw mut txh,
                                ALL_ACCESS,
                                &raw const oa,
                                core::ptr::null(),
                                mtm_h,
                                0,
                                0,
                                0,
                                core::ptr::null(),
                                core::ptr::null(),
                            )) && nt_success(crate::object::exports::ObReferenceObjectByHandle(
                                txh,
                                0,
                                &raw const object::TX_TYPE,
                                0,
                                &raw mut tx_obj,
                                core::ptr::null_mut(),
                            )) && nt_success(transaction::exports::TmCreateEnlistment(
                                &raw mut enh,
                                0,
                                ALL_ACCESS,
                                &raw const oa,
                                mrm_obj.cast(),
                                tx_obj.cast(),
                                0,
                                FULL_MASK,
                                core::ptr::null_mut(),
                            )) && nt_success(zw::ZwSetInformationEnlistment(
                                nk_ntabi::ob::Handle::from_raw(enh),
                                1,
                                payload.as_ptr().cast(),
                                payload.len() as u32,
                            ));
                        if !tx_obj.is_null() {
                            object::dereference(tx_obj.cast());
                        }
                        got
                    };
                    if !ok {
                        return Err("mux CLFS test: create/enlist TX failed");
                    }
                    Ok((txh, enh))
                };

            // Interleave RM client record 1 -> KTM TX1 (committed, unforgotten) ->
            // RM client record 2 -> KTM TX2 (in-doubt) -> RM client record 3 ->
            // KTM TX3 (committed + forgotten).
            let lsn1 = rm_stream
                .append_bytes(rm_rec1)
                .map_err(|_| "mux CLFS test: RM append #1 failed")?;
            MUX_SKIP_COMMIT.store(1, Ordering::Release);
            let (tx1, en1) = make_mux_tx(b"mux-tx1-commit")?;
            let _ = zw::ZwCommitTransaction(tx1, 0);

            let lsn2 = rm_stream
                .append_bytes(rm_rec2)
                .map_err(|_| "mux CLFS test: RM append #2 failed")?;
            let (tx2, en2) = make_mux_tx(b"mux-tx2-indoubt")?;

            let lsn3 = rm_stream
                .append_bytes(rm_rec3)
                .map_err(|_| "mux CLFS test: RM append #3 failed")?;
            MUX_SKIP_COMMIT.store(0, Ordering::Release);
            let (tx3, en3) = make_mux_tx(b"mux-tx3-done")?;
            let st_t3 = zw::ZwCommitTransaction(tx3, 1);

            // Close all pre-crash handles for both multiplexed streams.
            drop(rm_stream);
            let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en3));
            let _ = zw::ZwClose(tx3);
            let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en2));
            let _ = zw::ZwClose(tx2);
            let _ = zw::ZwClose(nk_ntabi::ob::Handle::from_raw(en1));
            let _ = zw::ZwClose(tx1);
            // SAFETY: release RM object ref obtained above.
            unsafe { object::dereference(mrm_obj.cast()) };
            let _ = zw::ZwClose(mrm_h);
            let _ = zw::ZwClose(mtm_h);
            if !nt_success(st_t3) || !(lsn1 < lsn2 && lsn2 < lsn3) {
                return Err("mux CLFS test: interleaved commit or LSN ordering failed");
            }

            // Dismount and remount `C:` before multiplexed recovery.
            let mux_dm_req = OpenRequest {
                desired_access: 0x8000_0000 | 0x4000_0000 | 0x0010_0000,
                share_access: 0x7,
                disposition: 1,
                create_options: 0x20,
                ..OpenRequest::new("\\??\\C:")
            };
            let (mux_vol_h, _) = file::open(&mux_dm_req)
                .map_err(|_| "mux CLFS test: open C: for dismount failed")?;
            file::flush(mux_vol_h).ok();
            let mux_dm = file::fs_control(mux_vol_h, 0x0009_0020, &[], &mut []);
            file::close(mux_vol_h);
            if !matches!(mux_dm, Ok(r) if nt_success(r.status)) {
                return Err("mux CLFS test: C: dismount failed");
            }

            // Re-open BOTH streams after remount and verify independent recovery.
            MUX_REC_COMMIT.store(0, Ordering::Release);
            MUX_REC_ROLLBACK.store(0, Ordering::Release);
            MUX_REC_LEAK.store(0, Ordering::Release);
            MUX_REC_LAST.store(0, Ordering::Release);

            let mut mtm2_h = nk_ntabi::ob::Handle::NULL;
            let mut mrm2_h = nk_ntabi::ob::Handle::NULL;
            let mut mrm2_obj = core::ptr::null_mut();
            let ktm_rec_ok = open_mux_tm_rm(&mut mtm2_h, &mut mrm2_h, &mut mrm2_obj);
            if !mrm2_obj.is_null() {
                // SAFETY: release RM object ref obtained by `open_mux_tm_rm`.
                unsafe { object::dereference(mrm2_obj.cast()) };
            }
            if !mrm2_h.is_null() {
                let _ = zw::ZwClose(mrm2_h);
            }
            if !mtm2_h.is_null() {
                let _ = zw::ZwClose(mtm2_h);
            }
            if !ktm_rec_ok
                || MUX_REC_COMMIT.load(Ordering::Acquire) != 1
                || MUX_REC_ROLLBACK.load(Ordering::Acquire) != 1
                || MUX_REC_LEAK.load(Ordering::Acquire) != 0
                || MUX_REC_LAST.load(Ordering::Acquire) != 1
            {
                return Err("mux CLFS test: KTM stream recovery mismatch");
            }

            let (api2, pin2) = transaction::clfs::ClfsApi::resolve()
                .ok_or("mux CLFS test: clfs.sys exports unavailable")?;
            let (rm_stream2, _, _) = transaction::clfs::ClfsLog::open(api2, pin2, None, &mux_rm_w)
                .map_err(|_| "mux CLFS test: reopen MIXED::RM stream failed")?;
            let (rm_records, _, _) = rm_stream2
                .read_all_records()
                .map_err(|_| "mux CLFS test: read MIXED::RM records failed")?;
            drop(rm_stream2);
            if rm_records.len() != 3
                || rm_records[0].as_slice() != rm_rec1
                || rm_records[1].as_slice() != rm_rec2
                || rm_records[2].as_slice() != rm_rec3
            {
                return Err("mux CLFS test: RM stream records mismatch after remount");
            }
        }

        // Set/Query TransactionPropertiesInformation and unsupported class rejection.
        let mut tx3_h = nk_ntabi::ob::Handle::NULL;
        let desc_u16: alloc::vec::Vec<u16> = "NkTx".encode_utf16().collect();
        let mut props_in = vec![0u8; 24 + desc_u16.len() * 2];
        props_in[8..16].copy_from_slice(&42_000i64.to_le_bytes());
        props_in[20..24].copy_from_slice(&((desc_u16.len() * 2) as u32).to_le_bytes());
        for (i, &ch) in desc_u16.iter().enumerate() {
            props_in[24 + i * 2..24 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        // SAFETY: valid kernel pointers, handle, and properties payload.
        let st_set_ok = unsafe {
            if !nt_success(zw::ZwCreateTransaction(
                &raw mut tx3_h,
                ALL_ACCESS,
                &raw const oa,
                core::ptr::null(),
                nk_ntabi::ob::Handle::NULL,
                0,
                0,
                0,
                core::ptr::null(),
                core::ptr::null(),
            )) {
                return Err("ZwCreateTransaction #3 failed");
            }
            zw::ZwSetInformationTransaction(
                tx3_h,
                1, // TransactionPropertiesInformation
                props_in.as_ptr().cast(),
                props_in.len() as u32,
            )
        };
        let st_set_bad =
            // SAFETY: valid handle, invalid info class 99.
            unsafe { zw::ZwSetInformationTransaction(tx3_h, 99, props_in.as_ptr().cast(), 24) };
        let mut props_out = vec![0u8; 64];
        let mut props_ret = 0u32;
        // SAFETY: valid handle and buffer.
        let st_q_props = unsafe {
            zw::ZwQueryInformationTransaction(
                tx3_h,
                1,
                props_out.as_mut_ptr().cast(),
                props_out.len() as u32,
                &raw mut props_ret,
            )
        };
        let got_to = i64::from_le_bytes(props_out[8..16].try_into().unwrap_or([0; 8]));
        let got_dlen = u32::from_le_bytes(props_out[20..24].try_into().unwrap_or([0; 4])) as usize;
        if !nt_success(st_set_ok)
            || st_set_bad != nk_ntabi::status::STATUS_INVALID_INFO_CLASS
            || !nt_success(st_q_props)
            || got_to != 42_000
            || got_dlen != desc_u16.len() * 2
        {
            let _ = zw::ZwClose(tx3_h);
            return Err("ZwSetInformationTransaction properties or invalid-class check failed");
        }

        // Freeze/Thaw enforcement: freeze transactions, launch commit on a helper
        // thread, verify it stays blocked while frozen, then thaw and observe completion.
        static COMMIT_DONE: AtomicU32 = AtomicU32::new(0);
        COMMIT_DONE.store(0, Ordering::Release);
        fn commit_worker(tx_addr: usize) {
            let h = core::ptr::with_exposed_provenance_mut::<core::ffi::c_void>(tx_addr);
            let _ = crate::syscall::zw::ZwCommitTransaction(nk_ntabi::ob::Handle::from_raw(h), 1);
            COMMIT_DONE.store(1, Ordering::Release);
        }
        // SAFETY: freeze transactions.
        if !nt_success(unsafe { zw::ZwFreezeTransactions(core::ptr::null(), core::ptr::null()) }) {
            let _ = zw::ZwClose(tx3_h);
            return Err("ZwFreezeTransactions failed");
        }
        let before_t = crate::kcore::thread::count();
        let _ = crate::kcore::thread::create(
            commit_worker,
            tx3_h.as_usize(),
            crate::kcore::thread::NORMAL_PRIORITY,
            crate::kcore::thread::ANYWHERE,
        )
        .map_err(|_| {
            let _ = zw::ZwThawTransactions();
            let _ = zw::ZwClose(tx3_h);
            "failed to spawn freeze commit worker"
        })?;
        // Wait 30 ms while frozen: commit worker MUST stay blocked.
        // SAFETY: short relative sleep.
        unsafe { crate::kcore::wait::wait(None, Some(-300_000)) };
        let done_while_frozen = COMMIT_DONE.load(Ordering::Acquire);
        let thaw_st = zw::ZwThawTransactions();
        crate::kcore::thread::settle(before_t);
        let done_after_thaw = COMMIT_DONE.load(Ordering::Acquire);
        let thaw_extra = zw::ZwThawTransactions();
        let _ = zw::ZwClose(tx3_h);
        if done_while_frozen != 0
            || !nt_success(thaw_st)
            || done_after_thaw != 1
            || thaw_extra != nk_ntabi::status::STATUS_NOT_LOCKED
        {
            return Err("NtFreezeTransactions / NtThawTransactions did not gate commit");
        }
    }
    Ok(())
}
