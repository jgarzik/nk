//! A registry hive and its files on a live NTFS volume: whose file it is, what
//! a log may be, and what becomes of a hive that cannot be written. What
//! Windows 10 19045 answered to the same calls, unless said otherwise.

use super::dos_devices::expect;
use crate::io::file::{self, Extra, KernelFile, OpenRequest};
use crate::registry::hive;
use crate::syscall::capture::{CapturedObjectAttributes, Requestor};
use crate::syscall::nt;
use alloc::vec;
use alloc::vec::Vec;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJ_CASE_INSENSITIVE, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;

const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// `GENERIC_READ | GENERIC_WRITE | DELETE | WRITE_DAC | SYNCHRONIZE`.
const ALL: u32 = 0xC015_0000;
/// `FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE`: what a
/// read-only file can be opened for.
const ATTRIBUTES: u32 = 0x0010_0180;
const SHARE_ALL: u32 = 7;
const FILE_BASIC_INFORMATION: u32 = 4;
const FILE_STANDARD_INFORMATION: u32 = 5;
const FILE_DISPOSITION_INFORMATION: u32 = 13;
const READONLY: u32 = 0x1;
const ARCHIVE: u32 = 0x20;
const KEY_ALL_ACCESS: u32 = 0x000F_003F;

const KEY: &str = "\\Registry\\Machine\\NkHive";
/// What is in a file that is no hive and no log.
const VICTIM: &[u8] = b"not a log";
const VALUE: &str = "NkValue";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn log_of(hive: &[u16], suffix: &str) -> Vec<u16> {
    hive.iter().copied().chain(suffix.encode_utf16()).collect()
}

fn open_for(
    name: &[u16],
    access: u32,
    disposition: u32,
    options: u32,
) -> Result<KernelFile, NtError> {
    let request = OpenRequest {
        desired_access: access,
        share_access: SHARE_ALL,
        disposition,
        create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT | options,
        ..OpenRequest::new("")
    };
    KernelFile::open_kernel_wide(&request, name, Extra::default()).map(|(file, _)| file)
}

fn open(name: &[u16], disposition: u32) -> Result<KernelFile, NtError> {
    open_for(name, ALL, disposition, FILE_NON_DIRECTORY_FILE)
}

fn make(name: &[u16], bytes: &[u8]) -> Result<(), &'static str> {
    let file = open(name, FILE_CREATE).map_err(|_| "a file could not be made")?;
    if bytes.is_empty() {
        return Ok(());
    }
    file.write_at(0, bytes)
        .map(|_| ())
        .map_err(|_| "a file could not be written")
}

/// The file `name` as far as it goes, up to 16 KiB.
fn first(name: &[u16]) -> Result<Vec<u8>, &'static str> {
    let file = open(name, FILE_OPEN).map_err(|_| "a file is not there")?;
    let mut bytes = vec![0u8; 16 * 1024];
    let read = file
        .read_at(0, &mut bytes)
        .map_err(|_| "a file could not be read")?;
    bytes.truncate(read.information);
    Ok(bytes)
}

fn delete(name: &[u16]) -> Result<(), &'static str> {
    open_for(name, ALL, FILE_OPEN, 0)
        .map_err(|_| "a file to delete is not there")?
        .set_information(FILE_DISPOSITION_INFORMATION, &[1])
        .map(|_| ())
        .map_err(|_| "a file could not be deleted")
}

/// Delete a hive's file and its logs.
fn delete_hive(hive: &[u16]) -> Result<(), &'static str> {
    for suffix in ["", ".LOG1", ".LOG2"] {
        delete(&log_of(hive, suffix))?;
    }
    Ok(())
}

fn attributes(name: &[u16]) -> Result<u32, &'static str> {
    let mut basic = [0u8; 40];
    open_for(name, ATTRIBUTES, FILE_OPEN, 0)
        .map_err(|_| "a file is not there")?
        .query_information(FILE_BASIC_INFORMATION, &mut basic)
        .map_err(|_| "a file without attributes")?;
    Ok(u32::from_le_bytes([
        basic[32], basic[33], basic[34], basic[35],
    ]))
}

fn set_attributes(name: &[u16], attributes: u32) -> Result<(), &'static str> {
    let mut basic = [0u8; 40];
    basic[32..36].copy_from_slice(&attributes.to_le_bytes());
    open_for(name, ATTRIBUTES, FILE_OPEN, 0)
        .map_err(|_| "a file is not there")?
        .set_information(FILE_BASIC_INFORMATION, &basic)
        .map(|_| ())
        .map_err(|_| "a file's attributes could not be set")
}

/// A clean hive with nothing in it.
fn image() -> Result<Vec<u8>, &'static str> {
    let mut hive = crate::lib::registry::Hive::new();
    let root = hive.root().map_err(|_| "no hive")?;
    crate::lib::registry::save::save(&hive, root, 1).map_err(|_| "a hive could not be written")
}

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

fn load(file: &[u16]) -> NTSTATUS {
    with(&wide(KEY), |key| {
        // SAFETY: the attributes and the names outlive the call.
        with(file, |file| unsafe { nt::NtLoadKey(key, file) })
    })
}

fn unload() -> NTSTATUS {
    // SAFETY: the attributes and the name outlive the call.
    with(&wide(KEY), |key| unsafe { nt::NtUnloadKey(key) })
}

/// Do `f` with the hive's key, making the key if there is none.
fn with_key<R>(f: impl FnOnce(Handle) -> Result<R, &'static str>) -> Result<R, &'static str> {
    let mut key = Handle::NULL;
    let opened = with(&wide(KEY), |oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe {
            nt::NtCreateKey(
                &raw mut key,
                KEY_ALL_ACCESS,
                oa,
                0,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
            )
        }
    });
    expect("NtCreateKey", opened, STATUS_SUCCESS)?;
    let done = f(key);
    let _ = nt::NtClose(key);
    done
}

/// Set the value and flush; `want` is what the flush is to come to.
fn set_and_flush(want: NTSTATUS) -> Result<(), &'static str> {
    with_key(|key| {
        let mut text = wide(VALUE);
        let name = UNICODE_STRING {
            Length: 14,
            MaximumLength: 14,
            Buffer: text.as_mut_ptr(),
        };
        let value = 7u32;
        // SAFETY: the name and the value outlive the call.
        let set =
            unsafe { nt::NtSetValueKey(key, &raw const name, 0, 4, (&raw const value).cast(), 4) };
        expect("NtSetValueKey", set, STATUS_SUCCESS)?;
        expect("NtFlushKey", nt::NtFlushKey(key), want)
    })
}

/// Whether the hive file has the value.
fn has_value(hive: &[u16]) -> Result<bool, &'static str> {
    let bytes = first(hive)?;
    Ok(bytes.windows(7).any(|bytes| bytes == VALUE.as_bytes()))
}

/// The files of a hive that a user puts beside one another and names as they
/// like. A log that is a reparse point is refused, and neither it nor what it
/// leads to is touched (Windows follows it); a name that is no text is that
/// file and no other.
pub(super) fn files() -> Result<(), &'static str> {
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00AC;
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const OLD_LOG: usize = 1 << 20;
    let image = image()?;

    // A log that is a symbolic link to another file.
    let hive = wide("\\??\\C:\\NKLINK.DAT");
    let log = log_of(&hive, ".LOG1");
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
    let log = log_of(&hive, ".LOG1");
    make(&hive, &image)?;
    make(&log, &vec![0u8; OLD_LOG])?;
    make(&other, VICTIM)?;
    expect("NtLoadKey", load(&hive), STATUS_SUCCESS)?;
    let flushed = set_and_flush(STATUS_SUCCESS);
    let shared = [&hive, &log].map(|name| open(name, FILE_OPEN).is_ok());
    expect("NtUnloadKey", unload(), STATUS_SUCCESS)?;
    flushed?;
    if shared != [false, false] {
        return Err("a mounted hive's file could be opened");
    }
    if !has_value(&hive)? {
        return Err("a hive was not flushed to the file it was loaded from");
    }
    if first(&other)? != VICTIM {
        return Err("a hive was flushed to a file of another name");
    }
    let log_size = {
        let file = open(&log, FILE_OPEN).map_err(|_| "the log is not there")?;
        let mut standard = [0u8; 24];
        file.query_information(FILE_STANDARD_INFORMATION, &mut standard)
            .map_err(|_| "the log has no size")?;
        u64::from_le_bytes(standard[8..16].try_into().map_err(|_| "a size")?)
    };
    if !first(&log)?.starts_with(b"regf") || log_size >= OLD_LOG as u64 {
        return Err("a log is not what the last flush put there");
    }
    delete(&other)?;
    delete_hive(&hive)
}

/// Whoever may load a hive may load one whose file denies them everything, and
/// changes it. A read-only attribute goes, unless it is the only one. A log
/// that somebody has open keeps a clean hive from being loaded.
pub(super) fn access() -> Result<(), &'static str> {
    const DACL_SECURITY_INFORMATION: u32 = 4;
    let hive = wide("\\??\\C:\\NKDENY.DAT");
    make(&hive, &image()?)?;
    let denied =
        crate::lib::security::sddl::parse("D:P(D;;FA;;;WD)").map_err(|_| "a bad descriptor")?;
    let (file, _) = file::open(&OpenRequest {
        desired_access: ALL,
        ..OpenRequest::new("\\??\\C:\\NKDENY.DAT")
    })
    .map_err(|_| "the hive is not there")?;
    let set = file::set_security(file, DACL_SECURITY_INFORMATION, &denied);
    // Also exercise `NtQuerySecurityObject` through `FILE_TYPE`'s security
    // procedure (verifying it queries `ntfs.sys` via `IRP_MJ_QUERY_SECURITY`),
    // AND verify that an empty-name relative reopen (`RootDirectory = file,
    // ObjectName = ""`) still routes to NTFS rather than being misclassified as
    // a direct volume open after `RelatedFileObject` is cleared.
    let mut sd_out = [0u8; 256];
    let mut sd_need = 0u32;
    // SAFETY: `file` is a valid kernel handle and stack buffers are writable.
    let qst = unsafe {
        crate::syscall::nt::NtQuerySecurityObject(
            nk_ntabi::ob::Handle::from_u64(file),
            DACL_SECURITY_INFORMATION,
            sd_out.as_mut_ptr().cast(),
            sd_out.len() as u32,
            &raw mut sd_need,
        )
    };
    let (reopen_qst, reopen_need, reopen_sd) = {
        let mut empty_us = nk_ntabi::io::UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        };
        let reopen_oa = nk_ntabi::ob::OBJECT_ATTRIBUTES {
            Length: core::mem::size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: nk_ntabi::ob::Handle::from_u64(file).as_raw(),
            ObjectName: &raw mut empty_us,
            Attributes: OBJ_CASE_INSENSITIVE | nk_ntabi::ob::OBJ_KERNEL_HANDLE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut reopen_h = nk_ntabi::ob::Handle::NULL;
        let mut reopen_iosb = nk_ntabi::io::IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        // SAFETY: valid kernel-mode pointers for empty-name relative reopen of `file`.
        let ost = unsafe {
            crate::syscall::nt::NtOpenFile(
                &raw mut reopen_h,
                0x0012_0080, // SYNCHRONIZE | READ_CONTROL | FILE_READ_ATTRIBUTES
                &raw const reopen_oa,
                &raw mut reopen_iosb,
                7,
                0x20,
            )
        };
        let mut r_sd = [0u8; 256];
        let mut r_need = 0u32;
        let rq = if ost == STATUS_SUCCESS {
            // SAFETY: `reopen_h` is a live kernel handle and stack buffers are writable.
            let st = unsafe {
                crate::syscall::nt::NtQuerySecurityObject(
                    reopen_h,
                    DACL_SECURITY_INFORMATION,
                    r_sd.as_mut_ptr().cast(),
                    r_sd.len() as u32,
                    &raw mut r_need,
                )
            };
            let _ = crate::syscall::nt::NtClose(reopen_h);
            st
        } else {
            ost
        };
        (rq, r_need, r_sd)
    };
    file::close(file);
    let set = set.map_or_else(|error| error.status().as_raw(), |done| done.status);
    expect("the file's access list", set, STATUS_SUCCESS)?;
    expect("querying the file's access list", qst, STATUS_SUCCESS)?;
    expect(
        "querying empty-name relative reopen's access list",
        reopen_qst,
        STATUS_SUCCESS,
    )?;
    if sd_need < 20 {
        return Err("NtQuerySecurityObject on NTFS file returned an empty descriptor");
    }
    if reopen_need != sd_need || reopen_sd[..sd_need as usize] != sd_out[..sd_need as usize] {
        return Err("empty-name relative reopen did not query NTFS file's own DACL");
    }
    // Opening the volume itself (`\??\C:`, `FileName.Length == 0` with a
    // mounted `Vpb`) must query the volume device's security descriptor via
    // `device::security_procedure` rather than NTFS's root directory SD.
    {
        const OWNER_GROUP_DACL: u32 = 7;
        let (vol_h, _) = file::open(&OpenRequest {
            desired_access: 0x0012_0080, // SYNCHRONIZE | READ_CONTROL | FILE_READ_ATTRIBUTES
            share_access: 7,
            ..OpenRequest::new("\\??\\C:")
        })
        .map_err(|_| "opening volume \\??\\C: failed")?;
        let mut vol_sd = [0u8; 512];
        let mut vol_need = 0u32;
        // SAFETY: `vol_h` is a valid kernel handle and stack buffers are writable.
        let vol_qst = unsafe {
            crate::syscall::nt::NtQuerySecurityObject(
                nk_ntabi::ob::Handle::from_u64(vol_h),
                OWNER_GROUP_DACL,
                vol_sd.as_mut_ptr().cast(),
                vol_sd.len() as u32,
                &raw mut vol_need,
            )
        };
        file::close(vol_h);
        expect(
            "querying volume \\??\\C: descriptor",
            vol_qst,
            STATUS_SUCCESS,
        )?;
        if vol_need < 20 {
            return Err("NtQuerySecurityObject on volume \\??\\C: returned an empty descriptor");
        }
        if vol_need == sd_need && vol_sd[..vol_need as usize] == sd_out[..sd_need as usize] {
            return Err("volume \\??\\C: unexpectedly matched file DACL");
        }
    }
    // Verify `NtCreateFile` forwards `OBJECT_ATTRIBUTES.SecurityDescriptor` to
    // `ntfs.sys` via `ACCESS_STATE.SecurityDescriptor` (creating a file with
    // `D:P(D;;FA;;;WD)` immediately denies a user-mode open).
    let created_path = wide("\\??\\C:\\NKSDCR.DAT");
    let mut created_us = nk_ntabi::io::UNICODE_STRING {
        Length: (created_path.len() * 2) as u16,
        MaximumLength: (created_path.len() * 2) as u16,
        Buffer: created_path.as_ptr().cast_mut(),
    };
    let created_oa = nk_ntabi::ob::OBJECT_ATTRIBUTES {
        Length: core::mem::size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &raw mut created_us,
        Attributes: OBJ_CASE_INSENSITIVE | nk_ntabi::ob::OBJ_KERNEL_HANDLE,
        SecurityDescriptor: denied.as_ptr().cast_mut().cast(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut created_h = nk_ntabi::ob::Handle::NULL;
    let mut created_iosb = nk_ntabi::io::IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    // SAFETY: valid kernel-mode buffers and self-relative SD `denied`.
    let cst = unsafe {
        crate::syscall::nt::NtCreateFile(
            &raw mut created_h,
            ALL,
            &raw const created_oa,
            &raw mut created_iosb,
            core::ptr::null(),
            0x80, // FILE_ATTRIBUTE_NORMAL
            7,
            5, // FILE_OVERWRITE_IF
            nk_ntabi::io::FILE_SYNCHRONOUS_IO_NONALERT,
            core::ptr::null(),
            0,
        )
    };
    expect("create file with explicit SD", cst, STATUS_SUCCESS)?;
    // Verify `NtSetSecurityObject` through `FILE_TYPE` also reaches `ntfs.sys`.
    // SAFETY: `created_h` is live and `denied` is a valid self-relative SD.
    let sst = unsafe {
        crate::syscall::nt::NtSetSecurityObject(
            created_h,
            DACL_SECURITY_INFORMATION,
            denied.as_ptr().cast(),
        )
    };
    expect("NtSetSecurityObject on NTFS file", sst, STATUS_SUCCESS)?;
    let _ = crate::syscall::nt::NtClose(created_h);
    let user_denied = KernelFile::open(
        &OpenRequest::new("\\??\\C:\\NKSDCR.DAT"),
        &Requestor::user(),
    )
    .err()
    .map_or(STATUS_SUCCESS, NtError::as_raw);
    expect(
        "user open of SD-protected created file",
        user_denied,
        STATUS_ACCESS_DENIED,
    )?;
    if let Ok((del_h, _)) = file::open(&OpenRequest {
        desired_access: ALL,
        ..OpenRequest::new("\\??\\C:\\NKSDCR.DAT")
    }) {
        let del_ok =
            file::set_information(del_h, 13 /* FileDispositionInformation */, &[1]).is_ok();
        file::close(del_h);
        if !del_ok {
            return Err("failed to delete SD-protected test file");
        }
    }
    let user = Requestor::user();
    let refused = KernelFile::open(&OpenRequest::new("\\??\\C:\\NKDENY.DAT"), &user);
    let refused = refused.err().map_or(STATUS_SUCCESS, NtError::as_raw);
    expect("the file for a user", refused, STATUS_ACCESS_DENIED)?;
    let loaded = hive::load_key2_captured(
        &user,
        &CapturedObjectAttributes::for_kernel_name(wide(KEY), OBJ_CASE_INSENSITIVE),
        &CapturedObjectAttributes::for_kernel_name(hive.clone(), OBJ_CASE_INSENSITIVE),
    );
    let loaded = loaded.map_or_else(NtError::as_raw, |_| STATUS_SUCCESS);
    expect("NtLoadKey for a user", loaded, STATUS_SUCCESS)?;
    let flushed = set_and_flush(STATUS_SUCCESS);
    expect("NtUnloadKey", unload(), STATUS_SUCCESS)?;
    flushed?;
    if !has_value(&hive)? {
        return Err("a hive that denies its user was not flushed");
    }
    delete_hive(&hive)?;

    let hive = wide("\\??\\C:\\NKRO.DAT");
    make(&hive, &image()?)?;
    set_attributes(&hive, READONLY)?;
    let loaded = load(&hive);
    expect("only read-only", loaded, STATUS_ACCESS_DENIED)?;
    set_attributes(&hive, READONLY | ARCHIVE)?;
    expect("read-only", load(&hive), STATUS_SUCCESS)?;
    let flushed = set_and_flush(STATUS_SUCCESS);
    expect("NtUnloadKey", unload(), STATUS_SUCCESS)?;
    flushed?;
    if !has_value(&hive)? || attributes(&hive)? & READONLY != 0 {
        return Err("a read-only hive was not flushed, or is still read-only");
    }

    let held = open(&log_of(&hive, ".LOG1"), FILE_OPEN).map_err(|_| "no log")?;
    expect("a log in use", load(&hive), STATUS_SHARING_VIOLATION)?;
    drop(held);
    delete_hive(&hive)
}

/// A key of the boot loader's that is put on its file (`NtInitializeRegistry`):
/// while its logs cannot be opened the file is not written, what was recovered
/// from it is there, and a later flush writes it.
pub(super) fn bind() -> Result<(), &'static str> {
    const NAME: &str = "\\??\\C:\\NKBIND.DAT";
    let hive = wide(NAME);
    let [log1, log2] = [".LOG1", ".LOG2"].map(|suffix| log_of(&hive, suffix));
    let clean = image()?;
    let bound = || {
        with_key(|_| Ok(()))?;
        hive::bind_hive(KEY, NAME);
        Ok::<_, &'static str>(())
    };

    make(&hive, &clean)?;
    make(&log1, &[])?;
    let held = open(&log1, FILE_OPEN).map_err(|_| "no log")?;
    bound()?;
    let refused = set_and_flush(STATUS_SHARING_VIOLATION);
    drop(held);
    let flushed = set_and_flush(STATUS_SUCCESS);
    expect("NtUnloadKey", unload(), STATUS_SUCCESS)?;
    refused?;
    flushed?;
    if !has_value(&hive)? {
        return Err("a hive was not flushed once its log could be opened");
    }

    // The file as it was, marked as being written, and the log of the flush.
    let log = first(&log1)?;
    delete_hive(&hive)?;
    let mut dirty = clean.clone();
    dirty[4] = dirty[8].wrapping_add(1);
    let sum = crate::lib::registry::regf::checksum(&dirty);
    dirty[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
    // The log's entry has the sequence after the file's.
    make(&hive, &dirty)?;
    make(&log1, &log)?;
    drop(
        open_for(&log2, ALL, FILE_CREATE, FILE_DIRECTORY_FILE)
            .map_err(|_| "a directory could not be made")?,
    );
    bound()?;
    let recovered = with_key(|key| {
        let mut text = wide(VALUE);
        let name = UNICODE_STRING {
            Length: 14,
            MaximumLength: 14,
            Buffer: text.as_mut_ptr(),
        };
        let mut room = [0u32; 8];
        let mut length = 0;
        // SAFETY: the name and the outputs outlive the call.
        let status = unsafe {
            nt::NtQueryValueKey(
                key,
                &raw const name,
                2,
                room.as_mut_ptr().cast(),
                32,
                &raw mut length,
            )
        };
        expect("the recovered value", status, STATUS_SUCCESS)?;
        expect(
            "NtFlushKey without a log",
            nt::NtFlushKey(key),
            STATUS_FILE_IS_A_DIRECTORY,
        )
    });
    let untouched = open(&hive, FILE_OPEN).is_err();
    delete(&log2)?;
    let flushed = with_key(|key| expect("NtFlushKey", nt::NtFlushKey(key), STATUS_SUCCESS));
    expect("NtUnloadKey", unload(), STATUS_SUCCESS)?;
    recovered?;
    flushed?;
    let written = first(&hive)?;
    if !untouched || !has_value(&hive)? || written[4..8] != written[8..12] {
        return Err("a recovered hive was not flushed once it had a log");
    }

    // One that cannot be written can be unloaded all the same.
    let held = open(&log1, FILE_OPEN).map_err(|_| "no log")?;
    bound()?;
    let refused = set_and_flush(STATUS_SHARING_VIOLATION);
    let unloaded = unload();
    drop(held);
    refused?;
    expect("NtUnloadKey, unwritten", unloaded, STATUS_SUCCESS)?;
    delete_hive(&hive)
}
