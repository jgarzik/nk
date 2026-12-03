//! Disk-backed registry hives: `NtInitializeRegistry`, `NtFlushKey`,
//! `NtLoadKey`/`NtLoadKey2`/`NtLoadKeyEx`/`NtLoadKey3`,
//! `NtUnloadKey`/`NtUnloadKey2`/`NtUnloadKeyEx`, and `NtSaveKey`/`NtSaveKeyEx`.
//!
//! Flush follows Windows 10's four-step atomic protocol using `.LOG1`/`.LOG2`
//! (`HvLE`) transaction logs so a power loss at any point leaves either the
//! previous clean sequence or a dirty primary hive recoverable by
//! [`nk_cm::log::replay`].

#![allow(non_snake_case)]

use super::{HIVE, key_of, now, status, wide};
use crate::ex::pushlock::PushLock;
use crate::io::file::{self, IoError, OpenRequest};
use crate::ob::{handle, object};
use crate::svc::capture;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nk_cm::log::{self, LogError};
use nk_cm::regf::{BASE_BLOCK, Regf, checksum};
use nk_cm::save::{self, SaveError};
use nk_cm::{ImportError, KeyId};
use nk_ntabi::io::KERNEL_MODE;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::se::LUID;
use nk_ntabi::status::*;
use nk_se::token::{SE_BACKUP_PRIVILEGE, SE_RESTORE_PRIVILEGE};

const FILE_OPEN: u32 = 1;
const FILE_OPEN_IF: u32 = 3;
const FILE_OVERWRITE_IF: u32 = 5;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;
const FILE_STANDARD_INFORMATION: u32 = 5;
const FILE_WRITE_DATA: u32 = 0x0002;
const KEY_READ: u32 = 0x0002_0019;
const GENERIC_READ_SYNC: u32 = 0x8010_0000;
const GENERIC_RW_SYNC: u32 = 0xC010_0000;
const SHARE_RWD: u32 = 0x7;
const SHARE_RW: u32 = 0x3;
const REG_SZ: u32 = 1;
const REG_FORCE_UNLOAD: u32 = 1;
const IO_CHUNK: usize = 64 * 1024;
const MAX_HIVE_BYTES: usize = 64 * 1024 * 1024;

struct MountedHive {
    mount_id: u64,
    root: KeyId,
    reg_path: String,
    file_path: String,
    sequence: u32,
    next_log: u8,
    dirty: bool,
    generation: u64,
    /// `HIVE_WRITE_SEQ` snapshot captured under `HIVE.read()` when
    /// `last_flushed` was serialized. Any hive mutation increments
    /// `HIVE_WRITE_SEQ` while still holding `HIVE.lock()`, closing the
    /// durability gap between releasing `HIVE` and acquiring `MOUNTS` in
    /// [`mark_dirty`].
    flushed_write_seq: u64,
    last_flushed: Option<Vec<u8>>,
}

/// Serializes hive flushes and unloads so concurrent flushers cannot race on
/// sequence numbers, `.LOG1`/`.LOG2` slots, or primary hive I/O. Always ordered
/// strictly before [`MOUNTS`] and [`super::HIVE`] (see `doc/LOCKING.md`).
static FLUSH_LOCK: PushLock<()> = PushLock::ranked(crate::ex::pushlock::PassiveRank::CmFlush, ());

/// Mounted disk-backed hives. Always acquired outside [`super::HIVE`] and never
/// held across filesystem I/O or hive serialization (see `doc/LOCKING.md`).
static MOUNTS: PushLock<Vec<MountedHive>> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::CmMounts, Vec::new());
/// Monotonic counter incremented under `HIVE.lock()` on every hive mutation.
static HIVE_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);
static NEXT_MOUNT_ID: AtomicU64 = AtomicU64::new(1);
static REGISTRY_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Record that a mutation occurred under `HIVE.lock()` before releasing `HIVE`
/// so concurrent `NtFlushKey` / `NtUnloadKey2` calls never skip flushing a
/// mutation whose [`mark_dirty`] has not yet acquired [`MOUNTS`].
#[inline]
pub(super) fn bump_write_seq() {
    HIVE_WRITE_SEQ.fetch_add(1, Ordering::Release);
}

fn require_privilege(luid: u64, mode: i8) -> Result<(), NTSTATUS> {
    let ok = crate::se::access::SeSinglePrivilegeCheck(
        LUID {
            LowPart: luid as u32,
            HighPart: (luid >> 32) as i32,
        },
        mode,
    );
    if ok != 0 {
        Ok(())
    } else {
        Err(STATUS_PRIVILEGE_NOT_HELD)
    }
}

fn io_err(e: IoError) -> NTSTATUS {
    match e {
        IoError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
        IoError::Handle(s) | IoError::Refused(s) => s,
        IoError::NotCompleted { dispatch_status: s }
        | IoError::StatusMismatch {
            dispatch_status: s, ..
        } => s,
    }
}

fn save_err(e: SaveError) -> NTSTATUS {
    match e {
        SaveError::Tree(te) => status(te),
        SaveError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
        SaveError::TooLarge => STATUS_REGISTRY_IO_FAILED,
    }
}

fn import_err(e: ImportError) -> NTSTATUS {
    match e {
        ImportError::File(_) => STATUS_REGISTRY_CORRUPT,
        ImportError::Tree(te) => status(te),
    }
}

fn next_seq(cur: u32) -> u32 {
    let n = cur.wrapping_add(1);
    if n == 0 { 1 } else { n }
}

/// Read an entire NT file path into memory using `requestor_mode` for access
/// validation on the open.
fn read_nt_file_as(path: &str, requestor_mode: i8) -> Result<Vec<u8>, NTSTATUS> {
    let wide: Vec<u16> = path.encode_utf16().collect();
    let req = OpenRequest {
        desired_access: GENERIC_READ_SYNC,
        share_access: SHARE_RWD,
        disposition: FILE_OPEN,
        requestor_mode,
        ..OpenRequest::new(path)
    };
    // Open directly as an `ObRef` (enforcing `requestor_mode` access checks)
    // and wrap in a private kernel handle so no transient handle ever appears
    // in the caller's user handle table (ARCH-2, IO-2).
    let (ob, granted, _) = file::open_object_as(&req, &wide, &file::Extra::default())?;
    let fo = ob.cast::<nk_ntabi::io::FILE_OBJECT>();
    // SAFETY: `ob` holds a live `FILE_OBJECT`; mark `FO_HANDLE_CREATED` before
    // inserting the kernel handle so `handle_closed` sends `IRP_MJ_CLEANUP`.
    let kh = unsafe {
        file::set_file_flags(fo, nk_ntabi::io::FO_HANDLE_CREATED);
        let kh_res = handle::open_with(
            ob.body(),
            granted,
            nk_ob::handles::Attributes {
                inherit: false,
                protect_from_close: false,
            },
            true,
        );
        if kh_res.is_err() {
            file::clear_file_flags(fo, nk_ntabi::io::FO_HANDLE_CREATED);
        }
        drop(ob);
        kh_res?
    };
    let mut std_info = [0u8; 24];
    if let Err(e) = file::query_information(kh, FILE_STANDARD_INFORMATION, &mut std_info) {
        file::close(kh);
        return Err(io_err(e));
    }
    let eof = i64::from_le_bytes(std_info[8..16].try_into().unwrap_or([0; 8]));
    if eof < 0 || eof as usize > MAX_HIVE_BYTES {
        file::close(kh);
        return Err(STATUS_REGISTRY_CORRUPT);
    }
    let total = eof as usize;
    let mut buf = Vec::new();
    if buf.try_reserve_exact(total).is_err() {
        file::close(kh);
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    buf.resize(total, 0);
    let mut off = 0usize;
    while off < total {
        let chunk = (total - off).min(IO_CHUNK);
        match file::read_at(kh, off as i64, &mut buf[off..off + chunk]) {
            Ok(r) if nt_success(r.status) && r.information > 0 => {
                off += r.information.min(chunk);
            }
            Ok(r) if !nt_success(r.status) => {
                file::close(kh);
                return Err(r.status);
            }
            Ok(_) => {
                file::close(kh);
                return Err(STATUS_REGISTRY_IO_FAILED);
            }
            Err(e) => {
                file::close(kh);
                return Err(io_err(e));
            }
        }
    }
    file::close(kh);
    Ok(buf)
}

/// Write `data` at offset `start` on an open kernel file handle in chunks,
/// verifying completion status and exact byte counts.
fn write_chunks(handle: u64, start: usize, data: &[u8]) -> Result<(), NTSTATUS> {
    let mut off = 0usize;
    while off < data.len() {
        let chunk = (data.len() - off).min(IO_CHUNK);
        let r = file::write_at(handle, (start + off) as i64, &data[off..off + chunk])
            .map_err(io_err)?;
        if !nt_success(r.status) {
            return Err(r.status);
        }
        if r.information != chunk {
            return Err(STATUS_REGISTRY_IO_FAILED);
        }
        off += chunk;
    }
    Ok(())
}

fn flush_checked(handle: u64) -> Result<(), NTSTATUS> {
    let r = file::flush(handle).map_err(io_err)?;
    if nt_success(r.status) {
        Ok(())
    } else {
        Err(r.status)
    }
}

/// Create/overwrite an NT file with `data` and flush it to disk.
fn write_new_file(path: &str, data: &[u8]) -> Result<(), NTSTATUS> {
    let req = OpenRequest {
        desired_access: GENERIC_RW_SYNC,
        share_access: SHARE_RW,
        disposition: FILE_OVERWRITE_IF,
        ..OpenRequest::new(path)
    };
    let (h, _) = file::open(&req)?;
    let res = write_chunks(h, 0, data).and_then(|()| flush_checked(h));
    file::close(h);
    res
}

/// Windows 10 four-step atomic hive flush:
/// 1. Write & flush `.LOG1`/`.LOG2` (`HvLE`) with dirty 4 KiB pages.
/// 2. Write & flush dirty primary base block (`PrimarySequence = new_seq`,
///    `SecondarySequence = prev_seq`).
/// 3. Write dirty bin pages (or full bins on first flush), truncate if shrunk,
///    and flush primary.
/// 4. Write & flush clean primary base block (`PrimarySequence == SecondarySequence`).
///
/// Returns `Ok(())` on full completion, or `Err((status, log_committed))` where
/// `log_committed == true` means Step 1 already wrote and flushed `log_path` so
/// the caller MUST alternate `next_log` before any retry to avoid overwriting
/// the sole valid recovery log.
fn atomic_flush_hive(
    file_path: &str,
    log_path: &str,
    prev_seq: u32,
    new_seq: u32,
    prev_image: Option<&[u8]>,
    new_image: &[u8],
) -> Result<(), (NTSTATUS, bool)> {
    let dirty = log::diff_dirty_pages(prev_image, new_image).map_err(|e| {
        (
            match e {
                LogError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
                _ => STATUS_REGISTRY_IO_FAILED,
            },
            false,
        )
    })?;
    let log_bytes = log::build_log_file(new_image, new_seq, &dirty).map_err(|e| {
        (
            match e {
                LogError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
                _ => STATUS_REGISTRY_IO_FAILED,
            },
            false,
        )
    })?;

    // Step 1: Write & flush `.LOG1` / `.LOG2`.
    write_new_file(log_path, &log_bytes).map_err(|st| (st, false))?;

    // Open primary hive file for atomic update.
    let disposition = if prev_image.is_some() {
        FILE_OPEN_IF
    } else {
        FILE_OVERWRITE_IF
    };
    let req = OpenRequest {
        desired_access: GENERIC_RW_SYNC,
        share_access: SHARE_RW,
        disposition,
        ..OpenRequest::new(file_path)
    };
    let (h, _) = file::open(&req).map_err(|st| (st, true))?;

    let result = (|| -> Result<(), NTSTATUS> {
        // Step 2: Mark primary dirty (`PrimarySequence = new_seq`, `SecondarySequence = prev_seq`).
        let mut dirty_base = [0u8; BASE_BLOCK];
        dirty_base.copy_from_slice(&new_image[..BASE_BLOCK]);
        dirty_base[0x04..0x08].copy_from_slice(&new_seq.to_le_bytes());
        dirty_base[0x08..0x0C].copy_from_slice(&prev_seq.to_le_bytes());
        let sum = checksum(&dirty_base);
        dirty_base[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
        write_chunks(h, 0, &dirty_base)?;
        flush_checked(h)?;

        // Step 3: Write dirty bin pages and adjust EOF if shrunk.
        if prev_image.is_none() {
            write_chunks(h, BASE_BLOCK, &new_image[BASE_BLOCK..])?;
        } else {
            for r in &dirty {
                let start = BASE_BLOCK + r.offset as usize;
                let end = start + r.size as usize;
                write_chunks(h, start, &new_image[start..end])?;
            }
            if let Some(prev) = prev_image
                && prev.len() > new_image.len()
            {
                let eof = (new_image.len() as i64).to_le_bytes();
                let r =
                    file::set_information(h, FILE_END_OF_FILE_INFORMATION, &eof).map_err(io_err)?;
                if !nt_success(r.status) {
                    return Err(r.status);
                }
            }
        }
        flush_checked(h)?;

        // Step 4: Seal clean primary base block (`PrimarySequence == SecondarySequence == new_seq`).
        write_chunks(h, 0, &new_image[..BASE_BLOCK])?;
        flush_checked(h)?;
        Ok(())
    })();

    file::close(h);
    result.map_err(|st| (st, true))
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
fn update_hivelist(reg_path: &str, file_path: Option<&str>) {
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
                    bump_write_seq();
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
            for u in path.encode_utf16() {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            bytes.extend_from_slice(&0u16.to_le_bytes());
            let _ = hive.set_value(key, &vname, REG_SZ, &bytes);
            bump_write_seq();
        }
        None => {
            if hive.delete_value(key, &vname).is_ok() {
                bump_write_seq();
            }
        }
    }
}

/// Resolve an `OBJECT_ATTRIBUTES` into a full NT path string (supporting
/// `RootDirectory` via `ob::query_name`).
///
/// # Safety
/// `oa_ptr` must satisfy `mode` (`PreviousMode`).
unsafe fn resolve_oa_path(oa_ptr: *const OBJECT_ATTRIBUTES, mode: i8) -> Result<String, NTSTATUS> {
    // SAFETY: per caller contract.
    let Some(oa) = unsafe { capture::capture_object_attributes(oa_ptr, mode) }? else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let rel = oa.name.unwrap_or_default();
    let rel_str = String::from_utf16_lossy(&rel);
    if oa.root.is_null() {
        return Ok(rel_str);
    }
    let (body, _) = handle::reference_for(oa.root as u64, None, 0, capture::handle_mode(mode))?;
    // SAFETY: `body` is a live referenced object.
    let prefix = unsafe { crate::ob::query_name(body.body()) }
        .map(|u| String::from_utf16_lossy(&u))
        .unwrap_or_default();
    if rel_str.is_empty() {
        Ok(prefix)
    } else if prefix.ends_with('\\') || rel_str.starts_with('\\') {
        Ok(format!("{prefix}{rel_str}"))
    } else {
        Ok(format!("{prefix}\\{rel_str}"))
    }
}

/// Strip `\REGISTRY\` (case-insensitive) prefix from an NT registry key path to
/// obtain the path relative to `Hive::root()`.
fn strip_registry_root(path: &str) -> Result<String, NTSTATUS> {
    let trimmed = path.trim_start_matches('\\');
    let mut parts = trimmed.splitn(2, '\\');
    let first = parts.next().unwrap_or("");
    if !first.eq_ignore_ascii_case("REGISTRY") {
        return Err(STATUS_OBJECT_PATH_SYNTAX_BAD);
    }
    let rest = parts.next().unwrap_or("").trim_matches('\\');
    if rest.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(String::from(rest))
}

/// Ensure parent keys exist and return (or create) the target key for `rel_path`.
fn create_path_under_root(rel_path: &str) -> Result<KeyId, NTSTATUS> {
    let mut hive = HIVE.lock();
    let mut cur = hive.root().map_err(status)?;
    let stamp = now();
    for part in rel_path.split('\\').filter(|p| !p.is_empty()) {
        let w = wide(part);
        let (child, created) = hive.create(cur, &w).map_err(status)?;
        if created {
            let _ = hive.set_last_write(child, stamp);
            let _ = hive.set_last_write(cur, stamp);
        }
        cur = child;
    }
    Ok(cur)
}

/// Read a hive file from disk (validating access under `requestor_mode`),
/// Read and recover a hive from `file_path` (plus optional `.LOG1`/`.LOG2`),
/// replaying `.LOG1`/`.LOG2` if dirty. Returns `(image, sequence, replayed_count, active_log_slot)`.
fn read_and_recover_hive(
    file_path: &str,
    requestor_mode: i8,
) -> Result<(Vec<u8>, u32, usize, Option<u8>), NTSTATUS> {
    let mut primary = read_nt_file_as(file_path, requestor_mode)?;
    let log1 = read_nt_file_as(&format!("{file_path}.LOG1"), requestor_mode).ok();
    let log2 = read_nt_file_as(&format!("{file_path}.LOG2"), requestor_mode).ok();
    let (replayed, active_slot) =
        match log::replay_with_slot(&mut primary, log1.as_deref(), log2.as_deref()) {
            Ok((n, slot)) => {
                if n > 0 {
                    kprintln!("cm: replayed {n} HvLE log entry(s) for {file_path}");
                }
                (n, slot)
            }
            Err(LogError::BadPrimary) | Err(LogError::MissingLog) => {
                return Err(STATUS_REGISTRY_CORRUPT);
            }
            Err(LogError::NoMemory) => return Err(STATUS_INSUFFICIENT_RESOURCES),
        };
    let seq = if primary.len() >= 8 {
        u32::from_le_bytes([primary[4], primary[5], primary[6], primary[7]])
    } else {
        1
    };
    Ok((primary, seq.max(1), replayed as usize, active_slot))
}

/// Validate and stage a REGF image into a standalone temporary `Hive` so
/// corrupt hives fail before any live `HIVE` mutation.
fn stage_regf_image(primary: &[u8]) -> Result<(nk_cm::Hive, KeyId), NTSTATUS> {
    let regf = Regf::parse(primary).map_err(|_| STATUS_REGISTRY_CORRUPT)?;
    let mut staged = nk_cm::Hive::new();
    let staged_root = staged.root().map_err(status)?;
    nk_cm::import(&mut staged, staged_root, &regf).map_err(import_err)?;
    Ok((staged, staged_root))
}

/// Load a hive from `file_path` onto `reg_path` (relative to `\Registry` or
/// full `\Registry\...`), stage-validate it before touching live `HIVE`, graft
/// its contents, and register it in `MOUNTS`. Serialized under `FLUSH_LOCK`
/// against concurrent `NtFlushKey` (`CM-1`).
fn load_hive_internal(
    reg_full: &str,
    file_path: &str,
    requestor_mode: i8,
) -> Result<KeyId, NTSTATUS> {
    let rel = strip_registry_root(reg_full)?;
    let _flush_guard = FLUSH_LOCK.lock();
    let (primary, seq, replayed, active_slot) = read_and_recover_hive(file_path, requestor_mode)?;
    let (staged, staged_root) = stage_regf_image(&primary)?;

    let target = create_path_under_root(&rel)?;
    let graft_write_seq = {
        let mut hive = HIVE.lock();
        hive.graft(target, &staged, staged_root).map_err(status)?;
        HIVE_WRITE_SEQ.fetch_add(1, Ordering::AcqRel) + 1
    };
    let canonical_reg = format!("\\REGISTRY\\{}", rel.to_ascii_uppercase());
    // When crash recovery replayed `.LOG1`/`.LOG2` in memory, the on-disk primary
    // file is still dirty: leave `last_flushed = None`, mark `dirty = true`, and
    // select the INACTIVE log slot for the next flush so we never overwrite the
    // sole valid recovery log before the primary is sealed (`CM-1`).
    let next_log = match active_slot {
        Some(0) => 1,
        _ => 0,
    };
    let (dirty, last_flushed) = if replayed > 0 {
        (true, None)
    } else {
        (false, Some(primary))
    };
    {
        let mut mounts = MOUNTS.lock();
        if let Some(existing) = mounts.iter_mut().find(|m| m.root == target) {
            existing.mount_id = NEXT_MOUNT_ID.fetch_add(1, Ordering::Relaxed);
            existing.file_path = String::from(file_path);
            existing.sequence = seq;
            existing.next_log = next_log;
            existing.dirty = dirty;
            existing.generation = u64::from(dirty);
            existing.flushed_write_seq = if dirty { 0 } else { graft_write_seq };
            existing.last_flushed = last_flushed;
        } else {
            mounts.push(MountedHive {
                mount_id: NEXT_MOUNT_ID.fetch_add(1, Ordering::Relaxed),
                root: target,
                reg_path: canonical_reg.clone(),
                file_path: String::from(file_path),
                sequence: seq,
                next_log,
                dirty,
                generation: u64::from(dirty),
                flushed_write_seq: if dirty { 0 } else { graft_write_seq },
                last_flushed,
            });
        }
    }
    update_hivelist(&canonical_reg, Some(file_path));
    Ok(target)
}

/// Flush a single mounted hive containing `key`. Caller must hold `FLUSH_LOCK`.
/// Returns `Ok(write_seq)` where `write_seq` is the `HIVE_WRITE_SEQ` value
/// captured under `HIVE.read()` when the flushed image was serialized (or
/// verified clean).
fn flush_mount_locked(key: KeyId) -> Result<u64, NTSTATUS> {
    // Snapshot mount metadata briefly under `MOUNTS.read()` + `HIVE.read()` —
    // never serialize or clone large buffers while holding `MOUNTS` + `HIVE`.
    let meta = {
        let mounts = MOUNTS.read();
        let hive = HIVE.read();
        let cur_write_seq = HIVE_WRITE_SEQ.load(Ordering::Acquire);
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
        let log_suffix = if m.next_log == 0 { ".LOG1" } else { ".LOG2" };
        let log_path = format!("{}{log_suffix}", m.file_path);
        (
            m.mount_id,
            m.root,
            m.file_path.clone(),
            log_path,
            m.sequence,
            next_seq(m.sequence),
            m.generation,
        )
    };

    let (mount_id, root, file_path, log_path, prev_seq, new_seq, snap_gen) = meta;

    // Serialize under `HIVE.read()` only (without holding `MOUNTS`), capturing
    // the exact `HIVE_WRITE_SEQ` corresponding to `new_image`.
    let (new_image, ser_write_seq) = {
        let hive = HIVE.read();
        let seq = HIVE_WRITE_SEQ.load(Ordering::Acquire);
        match save::save(&hive, root, new_seq) {
            Ok(bytes) => (bytes, seq),
            Err(e) => return Err(save_err(e)),
        }
    };

    // Clone prior flushed image under `MOUNTS.read()` only (without holding `HIVE`).
    let prev_image = {
        let mounts = MOUNTS.read();
        mounts
            .iter()
            .find(|m| m.root == root && m.mount_id == mount_id)
            .and_then(|m| m.last_flushed.clone())
    };

    if let Err((st, log_committed)) = atomic_flush_hive(
        &file_path,
        &log_path,
        prev_seq,
        new_seq,
        prev_image.as_deref(),
        &new_image,
    ) {
        if log_committed {
            // Step 1 committed `.LOG1`/`.LOG2` and Step 2+ may have dirtied the
            // on-disk primary: alternate `next_log`, advance `sequence` so the
            // next retry uses a strictly fresher sequence, and clear
            // `last_flushed` so the retry writes a full primary image (`CM-1`).
            let mut mounts = MOUNTS.lock();
            if let Some(m) = mounts
                .iter_mut()
                .find(|m| m.root == root && m.mount_id == mount_id)
            {
                m.sequence = new_seq;
                m.next_log ^= 1;
                m.last_flushed = None;
            }
        }
        return Err(st);
    }

    let mut mounts = MOUNTS.lock();
    if let Some(m) = mounts
        .iter_mut()
        .find(|m| m.root == root && m.mount_id == mount_id)
    {
        m.sequence = new_seq;
        m.next_log ^= 1;
        m.flushed_write_seq = ser_write_seq;
        // Only clear `dirty` if no concurrent mutation bumped `generation`
        // since we captured `snap_gen` before serializing `new_image`. Any
        // mutation that completed after `ser_write_seq` but has not yet run
        // `mark_dirty` is still caught by `flushed_write_seq != HIVE_WRITE_SEQ`.
        if m.generation == snap_gen {
            m.dirty = false;
        }
        m.last_flushed = Some(new_image);
    }
    Ok(ser_write_seq)
}

/// Flush a single mounted hive by its `root` (or any descendant) `KeyId`.
fn flush_mount_by_key(key: KeyId) -> NTSTATUS {
    let _guard = FLUSH_LOCK.lock();
    match flush_mount_locked(key) {
        Ok(_) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// True once `\Registry\Machine\DRIVERS` has been loaded from `\SystemRoot`.
static DRIVERS_HIVE_LOADED: AtomicBool = AtomicBool::new(false);

/// Load `\SystemRoot\System32\Config\DRIVERS` onto `\Registry\Machine\DRIVERS`
/// once `\SystemRoot` is mounted so PnP can match non-boot inbox drivers (VGA,
/// USB xHCI, e1000) before user mode starts.
pub fn load_drivers_hive() {
    if DRIVERS_HIVE_LOADED.swap(true, Ordering::AcqRel) {
        return;
    }
    if crate::ob::lookup(None, &wide("\\SystemRoot")).is_err() {
        DRIVERS_HIVE_LOADED.store(false, Ordering::Release);
        return;
    }
    match load_hive_internal(
        "\\Registry\\Machine\\DRIVERS",
        "\\SystemRoot\\System32\\Config\\DRIVERS",
        KERNEL_MODE,
    ) {
        Ok(_) => kprintln!("cm: loaded \\SystemRoot\\System32\\Config\\DRIVERS"),
        Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => {}
        Err(st) => kprintln!("cm: could not load DRIVERS hive: {st:#x}"),
    }
}

/// `NtInitializeRegistry`: bind boot-loaded `SYSTEM` hive to disk
/// (`\SystemRoot\System32\Config\SYSTEM`), import crash-recovered `HvLE` state
/// if replayed, load extra on-disk machine/default hives if present, and
/// populate `Control\hivelist`.
pub extern "C" fn NtInitializeRegistry(_boot_condition: u16) -> NTSTATUS {
    if REGISTRY_INITIALIZED.swap(true, Ordering::AcqRel) {
        return STATUS_SUCCESS;
    }

    // Bind `\Registry\Machine\SYSTEM` to `\SystemRoot\System32\Config\SYSTEM`
    // if `\SystemRoot` is available in the object namespace. In WinPE (`MININT`)
    // mode Windows keeps `SYSTEM` in-memory only (not backed in `hivelist`).
    let has_sysroot = crate::ob::lookup(None, &wide("\\SystemRoot")).is_ok();
    if has_sysroot {
        update_hivelist("\\REGISTRY\\MACHINE\\HARDWARE", Some(""));
        if !super::is_winpe() {
            let sys_path = "\\SystemRoot\\System32\\Config\\SYSTEM";
            let _flush_guard = FLUSH_LOCK.lock();
            let sys_key = {
                let hive = HIVE.read();
                hive.open(KeyId::from_index(0), &wide("MACHINE\\SYSTEM"))
                    .ok()
            };
            if let Some(root) = sys_key {
                let (seq, next_log, last_flushed) =
                    match read_and_recover_hive(sys_path, KERNEL_MODE) {
                        Ok((img, seq, replayed, active_slot)) => {
                            if replayed > 0 {
                                // Crash recovery replayed `.LOG1`/`.LOG2` onto the
                                // on-disk SYSTEM hive: stage-validate and import the
                                // recovered state into the live SYSTEM key.
                                match stage_regf_image(&img) {
                                    Ok((staged, staged_root)) => {
                                        let mut hive = HIVE.lock();
                                        if let Err(e) = hive.graft(root, &staged, staged_root) {
                                            kprintln!(
                                                "cm: failed to graft recovered SYSTEM hive: {e:?}"
                                            );
                                        } else {
                                            bump_write_seq();
                                        }
                                    }
                                    Err(st) => {
                                        kprintln!(
                                            "cm: failed to stage recovered SYSTEM hive: {st:#x}"
                                        );
                                    }
                                }
                            }
                            let nl = match active_slot {
                                Some(0) => 1,
                                _ => 0,
                            };
                            let lf = if replayed > 0 { None } else { Some(img) };
                            (seq, nl, lf)
                        }
                        Err(_) => (1, 0, None),
                    };
                {
                    let mut mounts = MOUNTS.lock();
                    if !mounts.iter().any(|m| m.root == root) {
                        mounts.push(MountedHive {
                            mount_id: NEXT_MOUNT_ID.fetch_add(1, Ordering::Relaxed),
                            root,
                            reg_path: String::from("\\REGISTRY\\MACHINE\\SYSTEM"),
                            file_path: String::from(sys_path),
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
                update_hivelist("\\REGISTRY\\MACHINE\\SYSTEM", Some(sys_path));
                // Flush SYSTEM immediately once writable so boot/BootExecute
                // mutations and `hivelist` updates reach disk + `.LOG1`.
                let _ = flush_mount_locked(root);
            }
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
            if let Err(st) = load_hive_internal(reg, file, KERNEL_MODE) {
                // Missing optional hives are normal in minimal images.
                if st != STATUS_OBJECT_NAME_NOT_FOUND && st != STATUS_OBJECT_PATH_NOT_FOUND {
                    kprintln!("cm: NtInitializeRegistry could not load {file}: {st:#x}");
                }
            }
        }
        load_drivers_hive();
    }

    STATUS_SUCCESS
}

/// [`NtFlushKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwflushkey):
/// atomically flush the disk-backed hive containing `key_handle` (writing
/// `.LOG1`/`.LOG2` `HvLE` first, then updating primary bins and sequence numbers).
pub extern "C" fn NtFlushKey(key_handle: *mut c_void) -> NTSTATUS {
    let held = match key_of(key_handle, 0) {
        Ok(h) => h,
        Err(st) => return st,
    };
    flush_mount_by_key(held.key())
}

/// `NtSaveKey`: serialize the subtree rooted at `key_handle` as a clean REGF
/// v1.5 file and write it to `file_handle`.
pub extern "C" fn NtSaveKey(key_handle: *mut c_void, file_handle: *mut c_void) -> NTSTATUS {
    NtSaveKeyEx(key_handle, file_handle, 0)
}

/// `NtSaveKeyEx`: serialize the subtree rooted at `key_handle` as a clean REGF
/// v1.5 file and write it to `file_handle`.
pub extern "C" fn NtSaveKeyEx(
    key_handle: *mut c_void,
    file_handle: *mut c_void,
    _format: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    if let Err(st) = require_privilege(SE_BACKUP_PRIVILEGE, mode) {
        return st;
    }
    let held = match key_of(key_handle, KEY_READ) {
        Ok(h) => h,
        Err(st) => return st,
    };
    let (file_obj, _) = match handle::reference_typed::<nk_ntabi::io::FILE_OBJECT>(
        nk_ntabi::ob::Handle::from_u64(file_handle as u64),
        FILE_WRITE_DATA,
        capture::handle_mode(mode),
    ) {
        Ok(f) => f,
        Err(st) => return st,
    };
    let bytes = {
        let hive = HIVE.read();
        match save::save(&hive, held.key(), 1) {
            Ok(b) => b,
            Err(e) => return save_err(e),
        }
    };

    // Open a temporary kernel handle to the validated `FILE_OBJECT` so
    // `file::write_at` can read our kernel `bytes` buffer under `KERNEL_MODE`.
    // SAFETY: `file_obj` is a live referenced `FILE_OBJECT`.
    let kh = match unsafe {
        handle::open_with(
            file_obj.as_ptr().cast(),
            GENERIC_RW_SYNC,
            nk_ob::handles::Attributes {
                inherit: false,
                protect_from_close: false,
            },
            true,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let res = write_chunks(kh, 0, &bytes).and_then(|()| flush_checked(kh));
    file::close(kh);
    match res {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtLoadKey`: load a REGF hive from `source_file` onto `target_key`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtLoadKey(
    target_key: *const OBJECT_ATTRIBUTES,
    source_file: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { NtLoadKey2(target_key, source_file, 0) }
}

/// `NtLoadKey2`: load a REGF hive from `source_file` onto `target_key`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtLoadKey2(
    target_key: *const OBJECT_ATTRIBUTES,
    source_file: *const OBJECT_ATTRIBUTES,
    _flags: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    if let Err(st) = require_privilege(SE_RESTORE_PRIVILEGE, mode) {
        return st;
    }
    // SAFETY: per the contract.
    let reg_path = match unsafe { resolve_oa_path(target_key, mode) } {
        Ok(p) => p,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let file_path = match unsafe { resolve_oa_path(source_file, mode) } {
        Ok(p) => p,
        Err(st) => return st,
    };
    match load_hive_internal(&reg_path, &file_path, mode) {
        Ok(_) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtLoadKeyEx`: load a REGF hive and optionally return a root handle.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtLoadKeyEx(
    target_key: *const OBJECT_ATTRIBUTES,
    source_file: *const OBJECT_ATTRIBUTES,
    flags: u32,
    _trust_class_key: *mut c_void,
    _event: *mut c_void,
    desired_access: u32,
    root_handle: *mut *mut c_void,
    _io_status: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let st = unsafe { NtLoadKey2(target_key, source_file, flags) };
    if !nt_success(st) {
        return st;
    }
    if !root_handle.is_null() {
        // SAFETY: per the contract.
        return unsafe { super::NtOpenKey(root_handle, desired_access, target_key) };
    }
    STATUS_SUCCESS
}

/// `NtLoadKey3`: extended `NtLoadKeyEx`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtLoadKey3(
    target_key: *const OBJECT_ATTRIBUTES,
    source_file: *const OBJECT_ATTRIBUTES,
    flags: u32,
    _load_parameters: *const c_void,
    _load_parameter_count: u32,
    desired_access: u32,
    root_handle: *mut *mut c_void,
    _reserved: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtLoadKeyEx(
            target_key,
            source_file,
            flags,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            desired_access,
            root_handle,
            core::ptr::null_mut(),
        )
    }
}

/// `NtUnloadKey`: flush and unload a mounted hive subtree.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtUnloadKey(target_key: *const OBJECT_ATTRIBUTES) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { NtUnloadKey2(target_key, 0) }
}

/// `NtUnloadKey2`: flush and unload a mounted hive subtree (`REG_FORCE_UNLOAD`
/// forces unload even with open handles).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtUnloadKey2(
    target_key: *const OBJECT_ATTRIBUTES,
    flags: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    if let Err(st) = require_privilege(SE_RESTORE_PRIVILEGE, mode) {
        return st;
    }
    // SAFETY: per the contract.
    let reg_path = match unsafe { resolve_oa_path(target_key, mode) } {
        Ok(p) => p,
        Err(st) => return st,
    };
    let rel = match strip_registry_root(&reg_path) {
        Ok(r) => r,
        Err(st) => return st,
    };

    let _flush_guard = FLUSH_LOCK.lock();
    let key = {
        let hive = HIVE.read();
        match hive.open(KeyId::from_index(0), &wide(&rel)) {
            Ok(k) => k,
            Err(e) => return status(e),
        }
    };

    // Only an exact mounted hive root may be unloaded (never arbitrary keys).
    let is_mounted_root = MOUNTS.read().iter().any(|m| m.root == key);
    if !is_mounted_root {
        return STATUS_INVALID_PARAMETER;
    }

    // Flush before unloading; abort if flushing fails so dirty state is not
    // lost. Re-check `HIVE_WRITE_SEQ` under `HIVE.lock()` before removing the
    // subtree so a concurrent mutation in the flush-to-unload window cannot be
    // silently dropped without reaching disk.
    let force = (flags & REG_FORCE_UNLOAD) != 0;
    const MAX_UNLOAD_RETRIES: usize = 8;
    let mut removed = false;
    for _ in 0..MAX_UNLOAD_RETRIES {
        let flushed_seq = match flush_mount_locked(key) {
            Ok(seq) => seq,
            Err(st) => return st,
        };
        let mut hive = HIVE.lock();
        if HIVE_WRITE_SEQ.load(Ordering::Acquire) != flushed_seq {
            continue;
        }
        if let Err(e) = hive.remove_subtree(key, force) {
            return status(e);
        }
        bump_write_seq();
        removed = true;
        break;
    }
    if !removed {
        return STATUS_CANNOT_DELETE;
    }

    let removed_reg = {
        let mut mounts = MOUNTS.lock();
        let pos = mounts.iter().position(|m| m.root == key);
        pos.map(|i| mounts.remove(i).reg_path)
    };
    if let Some(reg) = removed_reg {
        update_hivelist(&reg, None);
    }
    STATUS_SUCCESS
}

/// `NtUnloadKeyEx`: unload a mounted hive subtree and optionally signal `event`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtUnloadKeyEx(
    target_key: *const OBJECT_ATTRIBUTES,
    event: *mut c_void,
) -> NTSTATUS {
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    // SAFETY: per the contract.
    let st = unsafe { NtUnloadKey2(target_key, 0) };
    if nt_success(st) && !event.is_null() {
        let mode = capture::mode();
        if let Ok((ev, _)) = handle::reference_for(
            event as u64,
            Some(&raw const object::EVENT_TYPE),
            EVENT_MODIFY_STATE,
            capture::handle_mode(mode),
        ) {
            // SAFETY: `ev` is a live `EVENT_TYPE` object (`KEVENT`).
            unsafe { crate::ke::wait::KeSetEvent(ev.body().cast(), 0, 0) };
        }
    }
    st
}
