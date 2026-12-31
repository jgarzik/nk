//! Disk-backed registry hives: `NtInitializeRegistry`, `NtFlushKey`,
//! `NtLoadKey`/`NtLoadKey2`/`NtLoadKeyEx`/`NtLoadKey3`,
//! `NtUnloadKey`/`NtUnloadKey2`/`NtUnloadKeyEx`, and `NtSaveKey`/`NtSaveKeyEx`.
//!
//! Flush follows Windows 10's four-step atomic protocol using `.LOG1`/`.LOG2`
//! (`HvLE`) transaction logs so a power loss at any point leaves either the
//! previous clean sequence or a dirty primary hive recoverable by
//! [`crate::lib::registry::log::replay`].

#![deny(unsafe_code)]
#![allow(non_snake_case)]

use super::{HIVE, key_of, now, status, try_wide, wide};
use crate::executive::pushlock::PushLock;
use crate::io::file::{IoError, KernelFile, OpenRequest};
use crate::kcore::seh;
use crate::lib::registry::log::{self, LogError, LogSlot};
use crate::lib::registry::regf::{BASE_BLOCK, Regf, checksum};
use crate::lib::registry::save::{self, SaveError};
use crate::lib::registry::{ImportError, KeyId};
use crate::lib::security::token::{SE_BACKUP_PRIVILEGE, SE_TCB_PRIVILEGE};
use crate::memory::pool::PoolArc;
use crate::object::{Whose, handle, object};
use crate::syscall::capture::{CapturedObjectAttributes, Requestor};
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::ob::Handle;
use nk_ntabi::status::*;

const TAG_HIVE_IMAGE: u32 = u32::from_le_bytes(*b"CmHv");

const FILE_OPEN: u32 = 1;
const FILE_OPEN_IF: u32 = 3;
/// Open a reparse point itself and not what it leads to.
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;
const FILE_BASIC_INFORMATION: u32 = 4;
const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_STANDARD_INFORMATION: u32 = 5;
const GENERIC_READ_SYNC: u32 = 0x8010_0000;
const GENERIC_RW_SYNC: u32 = 0xC010_0000;
/// `FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE`.
const ATTRIBUTES_SYNC: u32 = 0x0010_0180;
const SHARE_ALL: u32 = 0x7;
const REG_SZ: u32 = 1;
const REG_FORCE_UNLOAD: u32 = 1;
const IO_CHUNK: usize = 64 * 1024;
const MAX_HIVE_BYTES: usize = log::MAX_HIVE_BYTES;

/// Opaque monotonic identifier for a mounted disk-backed hive instance.
#[derive(Clone, Copy, PartialEq, Eq)]
struct MountId(u64);

/// The files of a hive, opened once, when it is mounted, and until it is
/// unloaded: a flush goes to them and looks no name up, and nobody else can
/// open them in the meantime.
struct HiveFiles {
    primary: KernelFile,
    /// `primary` is open to read only.
    read_only: bool,
    /// `.LOG1` and `.LOG2`, as far as they are open. One that is not is tried
    /// again by the next flush.
    logs: [crate::lib::kcore::BootOnce<KernelFile>; 2],
    /// Where `primary` is, by its device.
    path: Vec<u16>,
}

pub(super) struct MountedHive {
    mount_id: MountId,
    pub(super) root: KeyId,
    reg_path: String,
    /// `None` if there is no file to write to: the hive is in memory only.
    files: Option<PoolArc<HiveFiles>>,
    sequence: u32,
    next_log: LogSlot,
    dirty: bool,
    generation: u64,
    /// `HiveState::write_seq` snapshot captured under `HIVE.read()` when
    /// `last_flushed` was serialized. Any hive mutation increments
    /// `HiveState::write_seq` while still holding `HIVE.lock()`, closing the
    /// durability gap between releasing `HIVE` and acquiring `MOUNTS` in
    /// [`mark_dirty`].
    flushed_write_seq: u64,
    last_flushed: Option<PoolArc<Vec<u8>>>,
}

/// Fallible clone of a `&str` into an owned `String`.
pub(super) fn try_string(s: &str) -> Result<String, NtError> {
    let mut out = String::new();
    out.try_reserve_exact(s.len())
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    out.push_str(s);
    Ok(out)
}

/// Fallible concatenation of two string slices into an owned `String`.
pub(super) fn try_concat_str(a: &str, b: &str) -> Result<String, NtError> {
    let len = a
        .len()
        .checked_add(b.len())
        .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let mut out = String::new();
    out.try_reserve_exact(len)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    out.push_str(a);
    out.push_str(b);
    Ok(out)
}

/// Run `f` with a read lock on `MOUNTS`, preserving the `MOUNTS -> HIVE` lock order.
pub(super) fn with_mounts_read<R>(f: impl FnOnce(&[MountedHive]) -> R) -> R {
    let mounts = MOUNTS.read();
    f(&mounts)
}

/// Run `f` under `MOUNTS.read()` only if `key` is NOT a mounted hive root,
/// preventing TOCTOU races between mounting and deleting a key while strictly
/// preserving the `MOUNTS -> HIVE` lock order.
pub(super) fn guard_not_mounted<R>(
    key: KeyId,
    f: impl FnOnce() -> Result<R, NtError>,
) -> Result<R, NtError> {
    with_mounts_read(|mounts| {
        if mounts.iter().any(|m| m.root == key) {
            return Err(nk_ntabi::nt_err!(STATUS_CANNOT_DELETE));
        }
        f()
    })
}

/// Serializes hive flushes and unloads so concurrent flushers cannot race on
/// sequence numbers, `.LOG1`/`.LOG2` slots, or primary hive I/O. Always ordered
/// strictly before [`MOUNTS`] and [`super::HIVE`] (see `doc/LOCKING.md`).
static FLUSH_LOCK: PushLock<()> =
    PushLock::ranked(crate::executive::pushlock::PassiveRank::CmFlush, ());

/// Run `f` while holding `FLUSH_LOCK`, covered by `seh::drop_on_unwind` so an
/// SEH exception from the underlying filesystem driver cannot unwind past and
/// leak `FLUSH_LOCK`.
fn with_flush_lock<R>(f: impl FnOnce() -> R) -> R {
    seh::drop_on_unwind(FLUSH_LOCK.lock(), |_| f())
}

/// Mounted disk-backed hives. Always acquired outside [`super::HIVE`] and never
/// held across filesystem I/O or hive serialization (see `doc/LOCKING.md`).
static MOUNTS: PushLock<Vec<MountedHive>> = PushLock::ranked(
    crate::executive::pushlock::PassiveRank::CmMounts,
    Vec::new(),
);
// ATOMIC(stat): monotonic mount ID generator
static NEXT_MOUNT_ID: AtomicU64 = AtomicU64::new(1);
static REGISTRY_INIT_STARTED: crate::lib::kcore::BootOnce<()> = crate::lib::kcore::BootOnce::new();
static REGISTRY_HIVES_LOADED: crate::lib::kcore::BootOnce<()> = crate::lib::kcore::BootOnce::new();

/// Whether `NtInitializeRegistry` has finished loading the boot/default hives.
pub(crate) fn is_initialized() -> bool {
    REGISTRY_HIVES_LOADED.is_initialized()
}

fn next_mount_id() -> MountId {
    MountId(NEXT_MOUNT_ID.fetch_add(1, Ordering::Relaxed))
}

fn save_err(e: SaveError) -> NtError {
    match e {
        SaveError::Tree(te) => status(te),
        SaveError::NoMemory => nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES),
        SaveError::TooLarge => nk_ntabi::nt_err!(STATUS_REGISTRY_IO_FAILED),
    }
}

fn import_err(e: ImportError) -> NtError {
    match e {
        ImportError::File(_) => nk_ntabi::nt_err!(STATUS_REGISTRY_CORRUPT),
        ImportError::Tree(te) => status(te),
    }
}

fn next_seq(cur: u32) -> u32 {
    let n = cur.wrapping_add(1);
    if n == 0 { 1 } else { n }
}

/// Open the hive file or log `name` for synchronous I/O, with `options`
/// besides, and for nobody else, as Windows does.
///
/// It is the kernel that opens it, and no access list is asked: on Windows
/// whoever may load a hive (`SeRestorePrivilege`) may load any, and what
/// changes in it is written, whatever the file's list denies the caller.
/// `\??` in the name is `whose`.
fn open_file(
    name: &[u16],
    desired_access: u32,
    share_access: u32,
    disposition: u32,
    options: u32,
    whose: Whose,
) -> Result<KernelFile, NtError> {
    let default = OpenRequest::new("");
    let request = OpenRequest {
        desired_access,
        share_access,
        disposition,
        create_options: default.create_options | options,
        ..default
    };
    KernelFile::open_unchecked(&request, name, whose)
}

/// The `FILE_ATTRIBUTE_*` of `file`.
fn attributes_of(file: &KernelFile) -> Result<u32, NtError> {
    // FILE_BASIC_INFORMATION: four times, then the attributes.
    let mut basic = [0u8; 40];
    let r = file
        .query_information(FILE_BASIC_INFORMATION, &mut basic)
        .map_err(IoError::status)?;
    NtSuccess::from_status(r.status)?;
    Ok(u32::from_le_bytes([
        basic[32], basic[33], basic[34], basic[35],
    ]))
}

/// Do `work` with `file` and close it, also if the file system raises.
fn with_file<R>(
    file: KernelFile,
    work: impl FnOnce(&KernelFile) -> Result<R, NtError>,
) -> Result<R, NtError> {
    seh::drop_on_unwind(file, |file| work(file))
}

/// As [`open_file`], to read and write. A file that is refused for its
/// read-only attribute loses that, as on Windows. (One that has no other
/// attribute keeps it and stays refused, there as well: to set no attribute
/// at all is to change none.)
fn open_to_write(
    name: &[u16],
    disposition: u32,
    options: u32,
    whose: Whose,
) -> Result<KernelFile, NtError> {
    let open = || open_file(name, GENERIC_RW_SYNC, 0, disposition, options, whose);
    let refused = match open() {
        Err(why) if why == nk_ntabi::nt_err!(STATUS_ACCESS_DENIED) => why,
        opened => return opened,
    };
    let file = open_file(name, ATTRIBUTES_SYNC, SHARE_ALL, FILE_OPEN, options, whose)
        .map_err(|_| refused)?;
    with_file(file, |file| {
        let attributes = attributes_of(file)?;
        if attributes & FILE_ATTRIBUTE_READONLY == 0
            || (options & FILE_OPEN_REPARSE_POINT != 0
                && attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
        {
            return Err(refused);
        }
        let mut basic = [0u8; 40];
        basic[32..36].copy_from_slice(&(attributes & !FILE_ATTRIBUTE_READONLY).to_le_bytes());
        let r = file
            .set_information(FILE_BASIC_INFORMATION, &basic)
            .map_err(IoError::status)?;
        NtSuccess::from_status(r.status)?;
        Ok(())
    })?;
    open()
}

/// Open the log `name`, by its device. A reparse point is refused before
/// anything is done to it: what is there is another's file, or leads to one.
/// With `read_only`, for a hive that is, the log is there or is not opened.
fn open_log(name: &[u16], disposition: u32, read_only: bool) -> Result<KernelFile, NtError> {
    const OPTIONS: u32 = FILE_OPEN_REPARSE_POINT;
    let log = if read_only {
        open_file(
            name,
            GENERIC_READ_SYNC,
            SHARE_ALL,
            FILE_OPEN,
            OPTIONS,
            Whose::Kernel,
        )?
    } else {
        open_to_write(name, disposition, OPTIONS, Whose::Kernel)?
    };
    seh::drop_on_unwind(RefCell::new(Some(log)), |held| {
        if let Some(log) = &*held.borrow()
            && attributes_of(log)? & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        held.take()
            .ok_or(nk_ntabi::nt_err!(STATUS_REGISTRY_IO_FAILED))
    })
}

fn slot_index(slot: LogSlot) -> usize {
    match slot {
        LogSlot::Log1 => 0,
        LogSlot::Log2 => 1,
    }
}

impl HiveFiles {
    /// Open the hive file `name`. The kernel's own hives, those of no
    /// `caller`, may be on a medium that cannot be written: then to read only.
    fn open(name: &[u16], disposition: u32, caller: Option<Whose>) -> Result<Self, NtError> {
        let whose = caller.unwrap_or(Whose::Kernel);
        let (primary, read_only) = match open_to_write(name, disposition, 0, whose) {
            Err(why)
                if caller.is_none()
                    && (why == nk_ntabi::nt_err!(STATUS_ACCESS_DENIED)
                        || why == nk_ntabi::nt_err!(STATUS_MEDIA_WRITE_PROTECTED)) =>
            {
                let file = open_file(name, GENERIC_READ_SYNC, SHARE_ALL, FILE_OPEN, 0, whose)?;
                (file, true)
            }
            opened => (opened?, false),
        };
        let path = primary
            .reference_file_object()?
            .query_name()
            .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        Ok(Self {
            primary,
            read_only,
            logs: [const { crate::lib::kcore::BootOnce::new() }; 2],
            path,
        })
    }

    fn log(&self, slot: LogSlot) -> Option<&KernelFile> {
        self.logs[slot_index(slot)].try_get()
    }

    /// Open the logs beside the primary file that are not open yet: with
    /// `FILE_OPEN` those that are there, with `FILE_OPEN_IF` both. One thread
    /// at a time does this: whoever loads the hive, then whoever has
    /// `FLUSH_LOCK`. Whoever calls keeps `self` if the file system raises.
    fn open_logs(&self, disposition: u32) -> Result<(), NtError> {
        for slot in [LogSlot::Log1, LogSlot::Log2] {
            if self.log(slot).is_some() {
                continue;
            }
            let mut name = crate::rt::try_clone_slice(&self.path)?;
            crate::rt::try_extend_from_slice(&mut name, &try_wide(slot.suffix())?)?;
            match seh::drop_on_unwind(name, |name| open_log(name, disposition, self.read_only)) {
                Ok(log) => {
                    self.logs[slot_index(slot)].try_init(log).ok();
                }
                // Neither is a log to recover from.
                Err(error)
                    if disposition == FILE_OPEN
                        && (error == nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)
                            || error == nk_ntabi::nt_err!(STATUS_FILE_IS_A_DIRECTORY)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Do `work`, which may open and read files, and give `self` back with
    /// what it came to; close the files if a file system raises.
    fn during<R>(self, work: impl FnOnce(&Self) -> R) -> Result<(Self, R), NtError> {
        const GONE: NtError = nk_ntabi::nt_err!(STATUS_REGISTRY_IO_FAILED);
        seh::drop_on_unwind(RefCell::new(Some(self)), |held| {
            let done = work(held.borrow().as_ref().ok_or(GONE)?);
            held.take().map(|files| (files, done)).ok_or(GONE)
        })
    }
}

/// Read all of `kf`, which is its caller's to close if the file system raises.
fn read_nt_file(kf: &KernelFile) -> Result<Vec<u8>, NtError> {
    seh::drop_on_unwind(RefCell::new(Vec::<u8>::new()), |buf_cell| {
        let mut std_info = [0u8; 24];
        kf.query_information(FILE_STANDARD_INFORMATION, &mut std_info)
            .map_err(IoError::status)?;
        let eof = i64::from_le_bytes(std_info[8..16].try_into().unwrap_or([0; 8]));
        let Ok(total) = usize::try_from(eof) else {
            return Err(nk_ntabi::nt_err!(STATUS_REGISTRY_CORRUPT));
        };
        if total > MAX_HIVE_BYTES {
            return Err(nk_ntabi::nt_err!(STATUS_REGISTRY_CORRUPT));
        }
        {
            let mut buf = buf_cell.borrow_mut();
            if buf.try_reserve_exact(total).is_err() {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            buf.resize(total, 0);
        }
        let mut off = 0usize;
        let mut tmp = [0u8; 4096];
        while off < total {
            let chunk = (total - off).min(tmp.len());
            match kf.read_at(off as i64, &mut tmp[..chunk]) {
                Ok(r) => match NtSuccess::from_status(r.status) {
                    Ok(_) if r.information > 0 => {
                        let got = r.information.min(chunk);
                        buf_cell.borrow_mut()[off..off + got].copy_from_slice(&tmp[..got]);
                        off += got;
                    }
                    Ok(_) => {
                        return Err(nk_ntabi::nt_err!(STATUS_REGISTRY_IO_FAILED));
                    }
                    Err(err) => {
                        return Err(err);
                    }
                },
                Err(e) => {
                    return Err(IoError::status(e));
                }
            }
        }
        Ok(buf_cell.take())
    })
}

/// Write `data` at offset `start` on an open kernel file in chunks,
/// verifying completion status and exact byte counts.
fn write_chunks(file: &KernelFile, start: usize, data: &[u8]) -> Result<(), NtError> {
    let mut off = 0usize;
    while off < data.len() {
        let chunk = (data.len() - off).min(IO_CHUNK);
        let r = file
            .write_at((start + off) as i64, &data[off..off + chunk])
            .map_err(IoError::status)?;
        NtSuccess::from_status(r.status)?;
        if r.information != chunk {
            return Err(nk_ntabi::nt_err!(STATUS_REGISTRY_IO_FAILED));
        }
        off += chunk;
    }
    Ok(())
}

fn flush_checked(file: &KernelFile) -> Result<(), NtError> {
    let r = file.flush().map_err(IoError::status)?;
    NtSuccess::from_status(r.status)?;
    Ok(())
}

fn set_end_of_file(file: &KernelFile, end: usize) -> Result<(), NtError> {
    let r = file
        .set_information(FILE_END_OF_FILE_INFORMATION, &(end as i64).to_le_bytes())
        .map_err(IoError::status)?;
    NtSuccess::from_status(r.status)?;
    Ok(())
}

/// Windows 10 four-step atomic hive flush:
/// 1. Write & flush `.LOG1`/`.LOG2` (`HvLE`) with dirty 4 KiB pages.
/// 2. Write & flush dirty primary base block (`PrimarySequence = new_seq`,
///    `SecondarySequence = prev_seq`).
/// 3. Write dirty bin pages (or full bins on first flush), truncate if shrunk,
///    and flush primary.
/// 4. Write & flush clean primary base block (`PrimarySequence == SecondarySequence`).
///
/// Sets `log_committed` to `true` immediately after Step 1 commits the log
/// so the caller's [`FlushCommitGuard`] advances `sequence`, alternates
/// `next_log`, and clears `last_flushed` on any subsequent error or SEH unwind.
fn atomic_flush_hive(
    files: &HiveFiles,
    slot: LogSlot,
    prev_seq: u32,
    new_seq: u32,
    prev_image: Option<&[u8]>,
    new_image: &[u8],
    log_committed: &Cell<bool>,
) -> Result<(), NtError> {
    files.open_logs(FILE_OPEN_IF)?;
    let kf = &files.primary;
    let log = files
        .log(slot)
        .ok_or(nk_ntabi::nt_err!(STATUS_REGISTRY_IO_FAILED))?;
    let dirty = log::diff_dirty_pages(prev_image, new_image).map_err(|e| match e {
        LogError::NoMemory => nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES),
        _ => nk_ntabi::nt_err!(STATUS_REGISTRY_IO_FAILED),
    })?;
    let log_bytes = log::build_log_file(new_image, new_seq, &dirty).map_err(|e| match e {
        LogError::NoMemory => nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES),
        _ => nk_ntabi::nt_err!(STATUS_REGISTRY_IO_FAILED),
    })?;

    seh::drop_on_unwind((dirty, log_bytes), |(dirty, log_bytes)| {
        // Step 1: Write & flush `.LOG1` / `.LOG2`.
        set_end_of_file(log, 0)?;
        write_chunks(log, 0, log_bytes)?;
        flush_checked(log)?;
        log_committed.set(true);

        // Step 2: Mark primary dirty (`PrimarySequence = new_seq`, `SecondarySequence = prev_seq`).
        let mut dirty_base = [0u8; BASE_BLOCK];
        dirty_base.copy_from_slice(&new_image[..BASE_BLOCK]);
        dirty_base[0x04..0x08].copy_from_slice(&new_seq.to_le_bytes());
        dirty_base[0x08..0x0C].copy_from_slice(&prev_seq.to_le_bytes());
        let sum = checksum(&dirty_base);
        dirty_base[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
        write_chunks(kf, 0, &dirty_base)?;
        flush_checked(kf)?;

        // Step 3: Write dirty bin pages and adjust EOF if shrunk or on full rewrite.
        if prev_image.is_none() {
            write_chunks(kf, BASE_BLOCK, &new_image[BASE_BLOCK..])?;
        } else {
            for r in dirty {
                let start = BASE_BLOCK + r.offset as usize;
                let end = start + r.size as usize;
                write_chunks(kf, start, &new_image[start..end])?;
            }
        }
        if prev_image.is_none_or(|prev| prev.len() > new_image.len()) {
            set_end_of_file(kf, new_image.len())?;
        }
        flush_checked(kf)?;

        // Step 4: Seal clean primary base block (`PrimarySequence == SecondarySequence == new_seq`).
        write_chunks(kf, 0, &new_image[..BASE_BLOCK])?;
        flush_checked(kf)?;
        Ok(())
    })
}

/// Mark the mounted hive containing `key` (if any) as dirty. Must be called
/// with `cm::HIVE` unlocked.
pub(super) fn mark_dirty(key: KeyId) {
    if MOUNTS.read().is_empty() {
        return;
    }
    let mut mounts = MOUNTS.lock();
    let hive = HIVE.read();
    for m in mounts.iter_mut() {
        if hive.is_descendant(m.root, key) {
            m.dirty = true;
            m.generation = m.generation.wrapping_add(1);
        }
    }
}

/// Update `\Registry\Machine\SYSTEM\CurrentControlSet\Control\hivelist` with
/// `reg_path -> file_path` (or remove if `file_path` is `None`).
fn update_hivelist(reg_path: &str, file_path: Option<&[u16]>) {
    let list_path = wide("MACHINE\\SYSTEM\\CurrentControlSet\\Control\\hivelist");
    let vname = wide(reg_path);
    let mut hive = HIVE.lock();
    let Ok(root) = hive.root() else {
        return;
    };
    let key = match hive.open(root, &list_path) {
        Ok(k) => k,
        Err(_) => {
            // Create intermediate `Control\hivelist` if missing.
            let ctrl = wide("MACHINE\\SYSTEM\\CurrentControlSet\\Control");
            let Ok(ctrl_key) = hive.open(root, &ctrl) else {
                return;
            };
            match hive.create(ctrl_key, &wide("hivelist")) {
                Ok((k, _)) => {
                    hive.bump_write_seq();
                    k
                }
                Err(_) => return,
            }
        }
    };
    match file_path {
        Some(path) => {
            let Ok(mut bytes) = crate::rt::try_vec_with_capacity::<u8>((path.len() + 1) * 2) else {
                return;
            };
            for u in path {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            bytes.extend_from_slice(&0u16.to_le_bytes());
            hive.set_value(key, &vname, REG_SZ, &bytes).ok();
            hive.bump_write_seq();
        }
        None => {
            if hive.delete_value(key, &vname).is_ok() {
                hive.bump_write_seq();
            }
        }
    }
}

/// Resolve an already-captured `OBJECT_ATTRIBUTES` into a full NT path
/// (supporting `RootDirectory` for both OB directory/file handles and open
/// registry `KeyBody` handles).
fn resolve_captured_oa_path(
    rq: &Requestor<'_>,
    oa: &CapturedObjectAttributes,
) -> Result<Vec<u16>, NtError> {
    const SEPARATOR: u16 = b'\\' as u16;
    let root = oa.root();
    let name = oa.name().unwrap_or(&[]);
    if root.is_null() {
        return crate::rt::try_clone_slice(name);
    }
    let (body, _) = handle::reference_for(root.addr() as u64, None, 0, rq)?;
    let mut path = match body.downcast::<super::KeyBody>() {
        Ok(key_ref) => super::key_path(&key_ref)?,
        Err(other) => other.query_name().unwrap_or_default(),
    };
    if !name.is_empty() {
        if path.last() != Some(&SEPARATOR) && name.first() != Some(&SEPARATOR) {
            crate::rt::try_push(&mut path, SEPARATOR)?;
        }
        crate::rt::try_extend_from_slice(&mut path, name)?;
    }
    Ok(path)
}

/// The path of the key that `oa` names. One that is no text, for an unpaired
/// surrogate, is refused, for it would name another key as a `String`.
fn resolve_captured_key_path(
    rq: &Requestor<'_>,
    oa: &CapturedObjectAttributes,
) -> Result<String, NtError> {
    let path = resolve_captured_oa_path(rq, oa)?;
    if core::char::decode_utf16(path.iter().copied()).any(|unit| unit.is_err()) {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    }
    crate::rt::try_utf16_lossy(&path)
}

/// Strip `\REGISTRY\` (case-insensitive) prefix from an NT registry key path to
/// obtain the path relative to `Hive::root()`.
fn strip_registry_root(path: &str) -> Result<&str, NtError> {
    let trimmed = path.trim_start_matches('\\');
    let mut parts = trimmed.splitn(2, '\\');
    let first = parts.next().unwrap_or("");
    if !first.eq_ignore_ascii_case("REGISTRY") {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_PATH_SYNTAX_BAD));
    }
    let rest = parts.next().unwrap_or("").trim_matches('\\');
    if rest.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    Ok(rest)
}

/// A hive read from its files by [`recover_hive`].
struct Recovered {
    image: Vec<u8>,
    sequence: u32,
    /// How many log entries were replayed onto `image`.
    replayed: usize,
    active_slot: Option<LogSlot>,
}

/// Read a hive from its primary file, and, if that is dirty, replay the logs
/// that are beside it, which this opens. A clean one needs none.
fn recover_hive(files: &HiveFiles) -> Result<Recovered, NtError> {
    struct ReadState {
        primary: RefCell<Vec<u8>>,
        log1: RefCell<Option<Vec<u8>>>,
        log2: RefCell<Option<Vec<u8>>>,
    }
    seh::drop_on_unwind(
        ReadState {
            primary: RefCell::new(Vec::new()),
            log1: RefCell::new(None),
            log2: RefCell::new(None),
        },
        |st| {
            {
                let primary = read_nt_file(&files.primary)?;
                *st.primary.borrow_mut() = primary;
            }
            if log::is_dirty(&st.primary.borrow()) {
                files.open_logs(FILE_OPEN)?;
                // One that was made and never written to says nothing.
                let read_log = |slot| {
                    let Some(log) = files.log(slot) else {
                        return Ok(None);
                    };
                    let log = read_nt_file(log)?;
                    Ok::<_, NtError>((!log.is_empty()).then_some(log))
                };
                *st.log1.borrow_mut() = read_log(LogSlot::Log1)?;
                *st.log2.borrow_mut() = read_log(LogSlot::Log2)?;
            }
            let mut primary = st.primary.take();
            let log1 = st.log1.take();
            let log2 = st.log2.take();
            let (replayed, active_slot) =
                match log::replay_with_slot(&mut primary, log1.as_deref(), log2.as_deref()) {
                    Ok((n, slot)) => {
                        if n > 0 {
                            kprintln!("cm: replayed {n} HvLE log entry(s)");
                        }
                        (n, slot)
                    }
                    Err(LogError::BadPrimary)
                    | Err(LogError::MissingLog)
                    | Err(LogError::Corrupt) => {
                        return Err(nk_ntabi::nt_err!(STATUS_REGISTRY_CORRUPT));
                    }
                    Err(LogError::NoMemory) => {
                        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                    }
                };
            let seq = if primary.len() >= 8 {
                u32::from_le_bytes([primary[4], primary[5], primary[6], primary[7]])
            } else {
                1
            };
            Ok(Recovered {
                image: primary,
                sequence: seq.max(1),
                replayed: replayed as usize,
                active_slot,
            })
        },
    )
}

/// Validate and stage a REGF image into a standalone temporary `Hive` so
/// corrupt hives fail before any live `HIVE` mutation.
fn stage_regf_image(primary: &[u8]) -> Result<(crate::lib::registry::Hive, KeyId), NtError> {
    let regf = Regf::parse(primary).map_err(|_| nk_ntabi::nt_err!(STATUS_REGISTRY_CORRUPT))?;
    let mut staged = crate::lib::registry::Hive::new();
    let staged_root = staged.root().map_err(status)?;
    crate::lib::registry::import(&mut staged, staged_root, &regf).map_err(import_err)?;
    Ok((staged, staged_root))
}

/// Load a hive from the file `file_path` onto `reg_path` (relative to `\Registry` or
/// full `\Registry\...`), stage-validate it before touching live `HIVE`, graft
/// its contents, and register it in `MOUNTS`. Serialized under `FLUSH_LOCK`
/// against concurrent `NtFlushKey`. `caller` is whose `\??` is in `file_path`,
/// `None` for a hive the kernel loads for itself.
fn load_hive_internal(
    reg_full: &str,
    file_path: &[u16],
    caller: Option<Whose>,
) -> Result<KeyId, NtError> {
    let rel = strip_registry_root(reg_full)?;
    with_flush_lock(|| {
        let (files, read) = HiveFiles::open(file_path, FILE_OPEN, caller)?.during(|files| {
            let read = recover_hive(files)?;
            let staged = stage_regf_image(&read.image)?;
            seh::drop_on_unwind(Cell::new(Some((read, staged))), |kept| {
                // It will be written to: as on Windows its logs are made now
                // if they are not there, and if one cannot be opened the hive
                // is not loaded, clean or not.
                if !files.read_only {
                    files.open_logs(FILE_OPEN_IF)?;
                }
                kept.take()
                    .ok_or(nk_ntabi::nt_err!(STATUS_REGISTRY_IO_FAILED))
            })
        })?;
        let (
            Recovered {
                image: primary,
                sequence: seq,
                replayed,
                active_slot,
            },
            (staged, staged_root),
        ) = read?;
        let file_path = crate::rt::try_clone_slice(&files.path)?;
        let files = if files.read_only {
            None
        } else {
            Some(PoolArc::try_new(TAG_HIVE_IMAGE, files)?)
        };

        let mut parts_wide: Vec<Vec<u16>> = Vec::new();
        for part in rel.split('\\').filter(|p| !p.is_empty()) {
            parts_wide
                .try_reserve(1)
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
            parts_wide.push(try_wide(part)?);
        }
        let mut canonical_reg = try_concat_str("\\REGISTRY\\", rel)?;
        canonical_reg.make_ascii_uppercase();
        let reg_path_for_mount = try_string(&canonical_reg)?;
        // When crash recovery replayed `.LOG1`/`.LOG2` in memory, the on-disk primary
        // file is still dirty: leave `last_flushed = None`, mark `dirty = true`, and
        // select the INACTIVE log slot for the next flush so we never overwrite the
        // sole valid recovery log before the primary is sealed.
        let next_log = active_slot.map_or(LogSlot::Log1, LogSlot::other);
        let (dirty, last_flushed) = if replayed > 0 {
            (true, None)
        } else {
            (false, Some(PoolArc::try_new(TAG_HIVE_IMAGE, primary)?))
        };
        let target = {
            // Lock order: `MOUNTS` -> `HIVE`. Resolve/create target path, reject
            // loading onto an already-mounted root, graft the validated hive, and
            // pin `target` in `HIVE` atomically with no unpinned `KeyId` window.
            let mut mounts = MOUNTS.lock();
            mounts
                .try_reserve(1)
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
            let stamp = now();
            let mut hive = HIVE.lock();
            let mut cur = hive.root().map_err(status)?;
            let mut first_created: Option<KeyId> = None;
            let rollback_created = |hive: &mut super::HiveState,
                                    mounts: &mut [MountedHive],
                                    first: Option<KeyId>,
                                    cur: KeyId| {
                if let Some(first) = first
                    && hive.remove_subtree(first, true).is_err()
                {
                    // Under extreme OOM `remove_subtree` may fail; keep
                    // `write_seq` and enclosing parent mounts consistent
                    // with the remaining intermediate subkeys.
                    hive.bump_write_seq();
                    for m in mounts.iter_mut() {
                        if hive.is_descendant(m.root, cur) {
                            m.dirty = true;
                            m.generation = m.generation.wrapping_add(1);
                        }
                    }
                }
            };
            for part in &parts_wide {
                let (child, created) = match hive.create(cur, part) {
                    Ok(res) => res,
                    Err(e) => {
                        rollback_created(&mut hive, &mut mounts, first_created, cur);
                        return Err(status(e));
                    }
                };
                if created {
                    hive.set_last_write(child, stamp).ok();
                    hive.set_last_write(cur, stamp).ok();
                    if first_created.is_none() {
                        first_created = Some(child);
                    }
                }
                cur = child;
            }
            if mounts.iter().any(|m| m.root == cur) {
                rollback_created(&mut hive, &mut mounts, first_created, cur);
                return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_COLLISION));
            }
            if let Err(e) = hive.graft(cur, &staged, staged_root) {
                rollback_created(&mut hive, &mut mounts, first_created, cur);
                return Err(status(e));
            }
            hive.opened(cur);
            let graft_write_seq = hive.bump_write_seq();
            if first_created.is_some() {
                // Any pre-existing enclosing parent mount is now dirty because
                // we created intermediate subkeys under it.
                for m in mounts.iter_mut() {
                    if hive.is_descendant(m.root, cur) {
                        m.dirty = true;
                        m.generation = m.generation.wrapping_add(1);
                    }
                }
            }
            drop(hive);
            mounts.push(MountedHive {
                mount_id: next_mount_id(),
                root: cur,
                reg_path: reg_path_for_mount,
                files,
                sequence: seq,
                next_log,
                dirty,
                generation: u64::from(dirty),
                flushed_write_seq: if dirty { 0 } else { graft_write_seq },
                last_flushed,
            });
            cur
        };
        update_hivelist(&canonical_reg, Some(&file_path));
        Ok(target)
    })
}

/// RAII guard for [`flush_mount_locked`]: keeps owned flush buffers inside
/// `seh::drop_on_unwind` and ensures that if Step 1 committed `.LOG1`/`.LOG2`
/// and Step 2+ failed or unwound via SEH, `MOUNTS` still advances `sequence`,
/// alternates `next_log`, and clears `last_flushed`.
struct FlushCommitGuard {
    mount_id: MountId,
    root: KeyId,
    new_seq: u32,
    log_committed: Cell<bool>,
    files: PoolArc<HiveFiles>,
    slot: LogSlot,
    new_image: PoolArc<Vec<u8>>,
    prev_image: Option<PoolArc<Vec<u8>>>,
}

impl Drop for FlushCommitGuard {
    fn drop(&mut self) {
        if self.log_committed.get() {
            let mut mounts = MOUNTS.lock();
            if let Some(m) = mounts
                .iter_mut()
                .find(|m| m.root == self.root && m.mount_id == self.mount_id)
            {
                m.sequence = self.new_seq;
                m.next_log = m.next_log.other();
                m.last_flushed = None;
            }
        }
    }
}

/// Flush a single mounted hive containing `key`. Caller must hold `FLUSH_LOCK`.
/// Returns `Ok(write_seq)` where `write_seq` is the `HiveState::write_seq` value
/// captured under `HIVE.read()` when the flushed image was serialized (or
/// verified clean).
fn flush_mount_locked(key: KeyId) -> Result<u64, NtError> {
    // Snapshot mount metadata briefly under `MOUNTS.read()` + `HIVE.read()` —
    // never serialize or clone large buffers while holding `MOUNTS` + `HIVE`.
    let meta = {
        let mounts = MOUNTS.read();
        let hive = HIVE.read();
        let cur_write_seq = hive.write_seq();
        let mount = mounts
            .iter()
            .filter(|m| hive.is_descendant(m.root, key))
            .max_by_key(|m| m.reg_path.len());
        let Some(m) = mount else {
            return Ok(cur_write_seq);
        };
        if !m.dirty && m.last_flushed.is_some() && m.flushed_write_seq == cur_write_seq {
            return Ok(cur_write_seq);
        }
        let Some(files) = m.files.clone() else {
            return if m.dirty {
                Err(nk_ntabi::nt_err!(STATUS_REGISTRY_IO_FAILED))
            } else {
                Ok(cur_write_seq)
            };
        };
        (
            m.mount_id,
            m.root,
            files,
            m.next_log,
            m.sequence,
            next_seq(m.sequence),
            m.generation,
        )
    };

    let (mount_id, root, files, slot, prev_seq, new_seq, snap_gen) = meta;

    // Serialize under `HIVE.read()` only (without holding `MOUNTS`), capturing
    // the exact `HiveState::write_seq` corresponding to `new_image`.
    let (new_image, ser_write_seq) = {
        let hive = HIVE.read();
        let seq = hive.write_seq();
        match save::save(&hive, root, new_seq) {
            Ok(bytes) => (bytes, seq),
            Err(e) => return Err(save_err(e)),
        }
    };

    // O(1) `PoolArc` refcount bump under `MOUNTS.read()` (no multi-MiB copy under lock).
    let prev_image = {
        let mounts = MOUNTS.read();
        mounts
            .iter()
            .find(|m| m.root == root && m.mount_id == mount_id)
            .and_then(|m| m.last_flushed.clone())
    };

    let new_image_arc = PoolArc::try_new(TAG_HIVE_IMAGE, new_image)?;

    let guard = FlushCommitGuard {
        mount_id,
        root,
        new_seq,
        log_committed: Cell::new(false),
        files,
        slot,
        new_image: new_image_arc,
        prev_image,
    };

    let cached_image = seh::drop_on_unwind(guard, |g| {
        atomic_flush_hive(
            &g.files,
            g.slot,
            prev_seq,
            new_seq,
            g.prev_image.as_deref().map(Vec::as_slice),
            &g.new_image,
            &g.log_committed,
        )?;
        g.log_committed.set(false);
        Ok::<_, NtError>(PoolArc::clone(&g.new_image))
    })?;

    let mut mounts = MOUNTS.lock();
    if let Some(m) = mounts
        .iter_mut()
        .find(|m| m.root == root && m.mount_id == mount_id)
    {
        m.sequence = new_seq;
        m.next_log = m.next_log.other();
        m.flushed_write_seq = ser_write_seq;
        // Only clear `dirty` if no concurrent mutation bumped `generation`
        // since we captured `snap_gen` before serializing `new_image`. Any
        // mutation that completed after `ser_write_seq` but has not yet run
        // `mark_dirty` is still caught by `flushed_write_seq != HiveState::write_seq`.
        if m.generation == snap_gen {
            m.dirty = false;
        }
        m.last_flushed = Some(cached_image);
    }
    Ok(ser_write_seq)
}

/// Flush a single mounted hive by its `root` (or any descendant) `KeyId`.
fn flush_mount_by_key(key: KeyId) -> Result<(), NtError> {
    with_flush_lock(|| flush_mount_locked(key).map(|_| ()))
}

/// True once `\Registry\Machine\DRIVERS` has been loaded from `\SystemRoot`.
static DRIVERS_HIVE_LOADED: crate::lib::kcore::BootOnce<()> = crate::lib::kcore::BootOnce::new();

/// Load `\SystemRoot\System32\Config\DRIVERS` onto `\Registry\Machine\DRIVERS`
/// once `\SystemRoot` is mounted so PnP can match non-boot inbox drivers (VGA,
/// USB xHCI, e1000) before user mode starts.
pub(crate) fn load_drivers_hive() {
    if crate::object::lookup(None, &wide("\\SystemRoot")).is_err() {
        return;
    }
    if DRIVERS_HIVE_LOADED.try_init(()).is_err() {
        return;
    }
    match load_hive_internal(
        "\\Registry\\Machine\\DRIVERS",
        &wide("\\SystemRoot\\System32\\Config\\DRIVERS"),
        None,
    ) {
        Ok(_) => kprintln!("cm: loaded \\SystemRoot\\System32\\Config\\DRIVERS"),
        Err(e)
            if e == nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)
                || e == nk_ntabi::nt_err!(STATUS_OBJECT_PATH_NOT_FOUND) => {}
        Err(st) => kprintln!("cm: could not load DRIVERS hive: {:#x}", st.as_raw()),
    }
}

/// Mount the key `reg_path`, which is there, on the hive file `name` of the
/// kernel's own, and write it there: the boot loader brought what is in the
/// key and may have changed it. If the file was dirty, what its logs have is
/// put into the key first.
///
/// The file is written to only if it was read whole or holds no hive. If its
/// logs cannot be opened now the next flush tries again; if they cannot be
/// read, and the file needs them, the file is left as it is and the key is in
/// memory only.
pub(crate) fn bind_hive(reg_path: &str, name: &str) {
    with_flush_lock(|| {
        let root = {
            let hive = HIVE.read();
            let key = strip_registry_root(reg_path).map(wide);
            hive.root_id()
                .zip(key.ok())
                .and_then(|(root, key)| hive.open(root, &key).ok())
        };
        let Some(root) = root else {
            return;
        };
        let opened = HiveFiles::open(&wide(name), FILE_OPEN_IF, None)
            .and_then(|files| files.during(recover_hive));
        let (files, read) = match opened {
            Ok((files, read)) => (Some(files), read),
            Err(error) => (None, Err(error)),
        };
        let path = files
            .as_ref()
            .and_then(|files| crate::rt::try_clone_slice(&files.path).ok())
            .unwrap_or_else(|| wide(name));
        let (put, seq, next_log, last_flushed) = match read {
            Ok(Recovered {
                image,
                sequence,
                replayed,
                active_slot,
            }) => {
                let next_log = active_slot.map_or(LogSlot::Log1, LogSlot::other);
                if replayed > 0 {
                    (graft_recovered(root, &image), sequence, next_log, None)
                } else {
                    let image = PoolArc::try_new(TAG_HIVE_IMAGE, image).ok();
                    (Ok(()), sequence, next_log, image)
                }
            }
            // There is no hive in it that could be lost.
            Err(error) if error == nk_ntabi::nt_err!(STATUS_REGISTRY_CORRUPT) => {
                (Ok(()), 1, LogSlot::Log1, None)
            }
            Err(error) => (Err(error), 1, LogSlot::Log1, None),
        };
        let files = match put {
            Ok(()) => files
                .filter(|files| !files.read_only)
                .and_then(|files| PoolArc::try_new(TAG_HIVE_IMAGE, files).ok()),
            Err(error) => {
                kprintln!("cm: {name} is not written to: {:#x}", error.as_raw());
                // Closing them goes to the file system.
                drop(files);
                None
            }
        };
        if let Ok(reg_path) = try_string(reg_path) {
            let mut mounts = MOUNTS.lock();
            if !mounts.iter().any(|m| m.root == root) && mounts.try_reserve(1).is_ok() {
                // Pin mounted root in `HIVE` (lock order `MOUNTS` -> `HIVE`).
                HIVE.lock().opened(root);
                mounts.push(MountedHive {
                    mount_id: next_mount_id(),
                    root,
                    reg_path,
                    files,
                    sequence: seq,
                    next_log,
                    // Mark dirty so the first NtFlushKey persists boot/overlay state.
                    dirty: true,
                    generation: 1,
                    flushed_write_seq: 0,
                    last_flushed,
                });
            }
        }
        update_hivelist(reg_path, Some(&path));
        // Flush immediately so boot/BootExecute mutations and `hivelist`
        // updates reach disk + `.LOG1`.
        if let Err(error) = flush_mount_locked(root) {
            kprintln!("cm: {name} is not written yet: {:#x}", error.as_raw());
        }
    });
}

/// Put what was recovered of the hive mounted at `root`, `image`, into it.
fn graft_recovered(root: KeyId, image: &[u8]) -> Result<(), NtError> {
    let (staged, staged_root) = stage_regf_image(image)?;
    let mut hive = HIVE.lock();
    hive.graft(root, &staged, staged_root).map_err(status)?;
    hive.bump_write_seq();
    Ok(())
}

/// `NtInitializeRegistry`: bind boot-loaded `SYSTEM` hive to disk
/// (`\SystemRoot\System32\Config\SYSTEM`), import crash-recovered `HvLE` state
/// if replayed, load extra on-disk machine/default hives if present, and
/// populate `Control\hivelist`.
pub(crate) fn initialize_registry(rq: &Requestor<'_>, _boot_condition: u16) -> NtResult {
    rq.require_privilege(SE_TCB_PRIVILEGE)?;
    if REGISTRY_INIT_STARTED.try_init(()).is_err() {
        return Ok(NtSuccess::SUCCESS);
    }

    // Bind `\Registry\Machine\SYSTEM` to `\SystemRoot\System32\Config\SYSTEM`
    // if `\SystemRoot` is available in the object namespace. In WinPE (`MININT`)
    // mode Windows keeps `SYSTEM` in-memory only (not backed in `hivelist`).
    let has_sysroot = crate::object::lookup(None, &wide("\\SystemRoot")).is_ok();
    if has_sysroot {
        update_hivelist("\\REGISTRY\\MACHINE\\HARDWARE", Some(&[]));
        if !super::is_winpe() {
            bind_hive(
                "\\REGISTRY\\MACHINE\\SYSTEM",
                "\\SystemRoot\\System32\\Config\\SYSTEM",
            );
        }

        // Load additional standard hives if present on the boot volume.
        for (reg, file) in [
            (
                "\\Registry\\Machine\\SOFTWARE",
                "\\SystemRoot\\System32\\Config\\SOFTWARE",
            ),
            (
                "\\Registry\\User\\.DEFAULT",
                "\\SystemRoot\\System32\\Config\\DEFAULT",
            ),
            (
                "\\Registry\\Machine\\SAM",
                "\\SystemRoot\\System32\\Config\\SAM",
            ),
            (
                "\\Registry\\Machine\\SECURITY",
                "\\SystemRoot\\System32\\Config\\SECURITY",
            ),
        ] {
            if let Err(st) = load_hive_internal(reg, &wide(file), None) {
                // Missing optional hives are normal in minimal images.
                if st != nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)
                    && st != nk_ntabi::nt_err!(STATUS_OBJECT_PATH_NOT_FOUND)
                {
                    kprintln!(
                        "cm: NtInitializeRegistry could not load {file}: {:#x}",
                        st.as_raw()
                    );
                }
            }
        }
        load_drivers_hive();
        // Standard Windows registry hive symlinks created once the SECURITY
        // and DEFAULT hives are loaded (`lsass.exe` opens SAM through
        // `Machine\Security\SAM`).
        link_key_to_hive("Machine\\Security\\SAM", "\\Registry\\Machine\\SAM\\SAM");
        link_key_to_hive("User\\S-1-5-18", "\\Registry\\User\\.Default");
    }

    REGISTRY_HIVES_LOADED.init(());
    Ok(NtSuccess::SUCCESS)
}

/// `CmpLinkKeyToHive`: make `link` (below `\Registry`) a volatile symbolic
/// link to the key `target` names. As on Windows, this is a kernel-mode
/// `ZwCreateKey` with `REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK` and
/// no explicit descriptor, so the link inherits its parent's, then a
/// `SymbolicLinkValue`. Nothing is made if the key above `link` is not
/// there; a key already there is left as it is.
fn link_key_to_hive(link: &str, target: &str) {
    let Ok(root) = HIVE.lock().root() else {
        return;
    };
    let system = crate::lib::security::token::Token::system();
    let made = super::create_below_id(
        root,
        &wide(link),
        false,
        super::REG_OPTION_VOLATILE | super::REG_OPTION_CREATE_LINK,
        &[],
        Ok(None),
        Some(&system),
        crate::syscall::capture::PreviousMode::Kernel,
    );
    let st = match made {
        Ok((key, true)) => {
            let bytes: Vec<u8> = wide(target)
                .iter()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            super::set_value(
                key.id(),
                &wide("SymbolicLinkValue"),
                crate::lib::registry::REG_LINK,
                &bytes,
            )
        }
        Ok((_, false)) => STATUS_SUCCESS,
        Err(e)
            if e == nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)
                || e == nk_ntabi::nt_err!(STATUS_OBJECT_NAME_COLLISION) =>
        {
            STATUS_SUCCESS
        }
        Err(st) => st.as_raw(),
    };
    if st != STATUS_SUCCESS {
        kprintln!("cm: could not link {link} to {target}: {st:#x}");
    }
}

/// [`NtFlushKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwflushkey):
/// atomically flush the disk-backed hive containing `key_handle` (writing
/// `.LOG1`/`.LOG2` `HvLE` first, then updating primary bins and sequence numbers).
pub(crate) fn flush_key(rq: &Requestor<'_>, key_handle: Handle) -> NtResult {
    let held = key_of::<handle::NoAccess>(rq, key_handle)?;
    let key = held.key();
    seh::drop_on_unwind(held, |_| flush_mount_by_key(key))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSaveKey`: serialize the subtree rooted at `key_handle` as a clean REGF
/// v1.5 file and write it to `file_handle`.
pub(crate) fn save_key(rq: &Requestor<'_>, key_handle: Handle, file_handle: Handle) -> NtResult {
    save_key_ex(rq, key_handle, file_handle, 0)
}

/// `NtSaveKeyEx`: serialize the subtree rooted at `key_handle` as a clean REGF
/// v1.5 file and write it to `file_handle`.
pub(crate) fn save_key_ex(
    rq: &Requestor<'_>,
    key_handle: Handle,
    file_handle: Handle,
    _format: u32,
) -> NtResult {
    rq.require_privilege(SE_BACKUP_PRIVILEGE)?;
    let held = key_of::<super::KeyRead>(rq, key_handle)?;
    let file_granted = handle::lookup::<nk_ntabi::io::FILE_OBJECT, crate::io::file::FileWriteData>(
        file_handle,
        rq,
    )?;
    let bytes = {
        let hive = HIVE.read();
        save::save(&hive, held.key(), 1).map_err(save_err)?
    };
    drop(held);

    // Wrap owned `file_granted`, `bytes`, and `KernelFile` in `seh::drop_on_unwind`
    // so an SEH exception from the filesystem driver never leaks them.
    seh::drop_on_unwind((file_granted, bytes), |(file_granted, bytes)| {
        let kf = KernelFile::from_granted(file_granted, rq)?;
        seh::drop_on_unwind(kf, |kf| {
            write_chunks(kf, 0, bytes)?;
            let eof = (bytes.len() as i64).to_le_bytes();
            let eof_res = kf
                .set_information(FILE_END_OF_FILE_INFORMATION, &eof)
                .map_err(IoError::status)?;
            NtSuccess::from_status(eof_res.status)?;
            flush_checked(kf)
        })
    })?;
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtLoadKey` / `NtLoadKey2` on already-captured object attributes.
pub(crate) fn load_key2_captured(
    rq: &Requestor<'_>,
    target_oa: &CapturedObjectAttributes,
    source_oa: &CapturedObjectAttributes,
) -> NtResult {
    let reg_path = resolve_captured_key_path(rq, target_oa)?;
    let file_path = resolve_captured_oa_path(rq, source_oa)?;
    let whose = Whose::caller(source_oa.attributes());
    seh::drop_on_unwind((reg_path, file_path), |(reg_path, file_path)| {
        load_hive_internal(reg_path, file_path, Some(whose))
    })?;
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtLoadKeyEx` / `NtLoadKey3` on already-captured object attributes.
/// Returns `Some(PendingHandle)` when `open_root` is true so the caller can
/// publish it to `root_handle`.
pub(super) fn load_key_ex_captured(
    rq: &Requestor<'_>,
    target_oa: CapturedObjectAttributes,
    source_oa: &CapturedObjectAttributes,
    desired_access: u32,
    open_root: bool,
) -> Result<Option<handle::PendingHandle>, NtError> {
    let reg_path = resolve_captured_key_path(rq, &target_oa)?;
    let file_path = resolve_captured_oa_path(rq, source_oa)?;
    let whose = Whose::caller(source_oa.attributes());
    let target_oa = seh::drop_on_unwind(
        (Cell::new(Some(target_oa)), reg_path, file_path),
        |(oa_cell, reg_path, file_path)| {
            load_hive_internal(reg_path, file_path, Some(whose))?;
            oa_cell
                .take()
                .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))
        },
    )?;
    if open_root {
        let pending = super::open_key_core(rq, target_oa, desired_access, 0)?;
        return Ok(Some(pending));
    }
    Ok(None)
}

/// Core of `NtUnloadKey` / `NtUnloadKey2` on already-captured `target_key`.
pub(super) fn unload_key2_captured(
    rq: &Requestor<'_>,
    target_oa: &CapturedObjectAttributes,
    flags: u32,
) -> NtResult {
    let reg_path = resolve_captured_key_path(rq, target_oa)?;
    let rel_wide = try_wide(strip_registry_root(&reg_path)?)?;
    drop(reg_path);

    with_flush_lock(|| {
        let key = {
            let mounts = MOUNTS.read();
            let hive = HIVE.read();
            let root_id = hive
                .root_id()
                .ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
            let key = hive.open(root_id, &rel_wide).map_err(status)?;
            // Only an exact mounted hive root may be unloaded (never arbitrary keys).
            if !mounts.iter().any(|m| m.root == key) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            // Refuse unloading a hive that has active nested child mounts so
            // `remove_subtree` can never leave dangling `KeyId`s in `MOUNTS`.
            if mounts
                .iter()
                .any(|m| m.root != key && hive.is_descendant(key, m.root))
            {
                return Err(nk_ntabi::nt_err!(STATUS_CANNOT_DELETE));
            }
            key
        };
        drop(rel_wide);

        // Flush before unloading. If the files cannot be written the hive goes
        // all the same, as on Windows, and what was not flushed is lost: it
        // could never be unloaded otherwise. Only without memory is it kept,
        // unless forced: that passes. Hold `MOUNTS.lock()` -> `HIVE.lock()`
        // for the final write_seq verification, subtree removal, and mount
        // deregistration so `key`'s `KeyId` can never be freed and reused
        // before its `MOUNTS` entry goes.
        let force = (flags & REG_FORCE_UNLOAD) != 0;
        const MAX_UNLOAD_RETRIES: usize = 8;
        let mut removed: Option<MountedHive> = None;
        let mut unwritten = None;
        for _ in 0..MAX_UNLOAD_RETRIES {
            let flushed = flush_mount_locked(key);
            if let Err(error) = flushed
                && error == nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)
                && !force
            {
                return Err(error);
            }
            let mut mounts = MOUNTS.lock();
            let mut hive = HIVE.lock();
            if flushed.is_ok_and(|flushed| hive.write_seq() != flushed) {
                continue;
            }
            let Some(pos) = mounts.iter().position(|m| m.root == key) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            };
            if mounts
                .iter()
                .any(|m| m.root != key && hive.is_descendant(key, m.root))
            {
                return Err(nk_ntabi::nt_err!(STATUS_CANNOT_DELETE));
            }
            // Release the `MOUNTS` pin before checking open handles in `remove_subtree`,
            // restoring it if `remove_subtree` fails (e.g. live open handles without force).
            hive.closed(key);
            if let Err(err) = hive.remove_subtree(key, force) {
                hive.opened(key);
                return Err(status(err));
            }
            hive.bump_write_seq();
            drop(hive);
            removed = Some(mounts.remove(pos));
            unwritten = flushed.err();
            break;
        }
        let Some(MountedHive {
            reg_path, files, ..
        }) = removed
        else {
            return Err(nk_ntabi::nt_err!(STATUS_CANNOT_DELETE));
        };
        if let Some(error) = unwritten {
            kprintln!("cm: {reg_path} unloaded unwritten: {:#x}", error.as_raw());
        }
        // Closing them goes to the file system, with no lock on the mounts.
        drop(files);
        update_hivelist(&reg_path, None);
        Ok(NtSuccess::SUCCESS)
    })
}

/// Look up the optional event handle for `NtUnloadKeyEx`.
pub(super) fn lookup_unload_event(
    rq: &Requestor<'_>,
    event: Handle,
) -> Result<Option<object::ObRef<nk_ntabi::ke::KEVENT>>, NtError> {
    if event.is_null() {
        Ok(None)
    } else {
        Ok(Some(
            handle::lookup::<nk_ntabi::ke::KEVENT, object::EventModifyState>(event, rq)?
                .into_inner(),
        ))
    }
}

/// Core of `NtUnloadKeyEx` on an already-looked-up event and captured `target_key`.
pub(super) fn unload_key_ex_captured(
    rq: &Requestor<'_>,
    target_oa: &CapturedObjectAttributes,
    ev: Option<object::ObRef<nk_ntabi::ke::KEVENT>>,
) -> NtResult {
    seh::drop_on_unwind(ev, |ev| {
        let st = unload_key2_captured(rq, target_oa, 0)?;
        if let Some(ev) = ev {
            crate::object::event::signal_event_ref(ev);
        }
        Ok(st)
    })
}
