//! Disk-backed registry hives: `NtInitializeRegistry`, `NtFlushKey`,
//! `NtLoadKey`/`NtLoadKey2`/`NtLoadKeyEx`/`NtLoadKey3`,
//! `NtUnloadKey`/`NtUnloadKey2`/`NtUnloadKeyEx`, and `NtSaveKey`/`NtSaveKeyEx`.
//!
//! Flush follows Windows 10's four-step atomic protocol using `.LOG1`/`.LOG2`
//! (`HvLE`) transaction logs so a power loss at any point leaves either the
//! previous clean sequence or a dirty primary hive recoverable by
//! [`nk_registry::log::replay`].

#![allow(non_snake_case)]

use super::{HIVE, key_of, now, status, wide};
use crate::executive::pushlock::PushLock;
use crate::io::file::{IoError, KernelFile, OpenRequest};
use crate::object::{handle, object};
use crate::syscall::capture::{CapturedObjectAttributes, Requestor, Unsupported, UserIn, UserOut};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_registry::log::{self, LogError};
use nk_registry::regf::{BASE_BLOCK, Regf, checksum};
use nk_registry::save::{self, SaveError};
use nk_registry::{ImportError, KeyId};
use nk_security::token::{SE_BACKUP_PRIVILEGE, SE_RESTORE_PRIVILEGE, SE_TCB_PRIVILEGE};

const FILE_OPEN: u32 = 1;
const FILE_OPEN_IF: u32 = 3;
const FILE_OVERWRITE_IF: u32 = 5;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;
const FILE_STANDARD_INFORMATION: u32 = 5;
const GENERIC_READ_SYNC: u32 = 0x8010_0000;
const GENERIC_RW_SYNC: u32 = 0xC010_0000;
const SHARE_RWD: u32 = 0x7;
const SHARE_RW: u32 = 0x3;
const REG_SZ: u32 = 1;
const REG_FORCE_UNLOAD: u32 = 1;
const IO_CHUNK: usize = 64 * 1024;
const MAX_HIVE_BYTES: usize = log::MAX_HIVE_BYTES;

struct MountedHive {
    mount_id: u64,
    root: KeyId,
    reg_path: String,
    file_path: String,
    sequence: u32,
    next_log: u8,
    dirty: bool,
    generation: u64,
    /// `HiveState::write_seq` snapshot captured under `HIVE.read()` when
    /// `last_flushed` was serialized. Any hive mutation increments
    /// `HiveState::write_seq` while still holding `HIVE.lock()`, closing the
    /// durability gap between releasing `HIVE` and acquiring `MOUNTS` in
    /// [`mark_dirty`].
    flushed_write_seq: u64,
    last_flushed: Option<Arc<Vec<u8>>>,
}

/// Fallible clone of a `&str` into an owned `String`.
fn try_string(s: &str) -> Result<String, NTSTATUS> {
    let mut out = String::new();
    out.try_reserve_exact(s.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    out.push_str(s);
    Ok(out)
}

/// Fallible concatenation of two string slices into an owned `String`.
fn try_concat_str(a: &str, b: &str) -> Result<String, NTSTATUS> {
    let len = a
        .len()
        .checked_add(b.len())
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let mut out = String::new();
    out.try_reserve_exact(len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    out.push_str(a);
    out.push_str(b);
    Ok(out)
}

/// Run `f` under `MOUNTS.read()` only if `key` is NOT a mounted hive root,
/// preventing TOCTOU races between mounting and deleting a key while strictly
/// preserving the `MOUNTS -> HIVE` lock order.
pub(super) fn guard_not_mounted<R>(
    key: KeyId,
    f: impl FnOnce() -> Result<R, NTSTATUS>,
) -> Result<R, NTSTATUS> {
    let mounts = MOUNTS.read();
    if mounts.iter().any(|m| m.root == key) {
        return Err(STATUS_CANNOT_DELETE);
    }
    f()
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
    crate::kcore::seh::drop_on_unwind(FLUSH_LOCK.lock(), |_| f())
}

/// Mounted disk-backed hives. Always acquired outside [`super::HIVE`] and never
/// held across filesystem I/O or hive serialization (see `doc/LOCKING.md`).
static MOUNTS: PushLock<Vec<MountedHive>> = PushLock::ranked(
    crate::executive::pushlock::PassiveRank::CmMounts,
    Vec::new(),
);
// ATOMIC(stat): monotonic mount ID generator
static NEXT_MOUNT_ID: AtomicU64 = AtomicU64::new(1);
static REGISTRY_INITIALIZED: nk_kcore::BootOnce<()> = nk_kcore::BootOnce::new();

fn require_privilege(luid: u64, rq: &Requestor<'_>) -> Result<(), NTSTATUS> {
    if crate::security::access::has_privilege_id(luid, rq) {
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

/// Read an entire NT file path into memory using `rq` for access
/// validation on the open.
fn read_nt_file_as(path: &str, rq: &Requestor<'_>) -> Result<Vec<u8>, NTSTATUS> {
    let req = OpenRequest {
        desired_access: GENERIC_READ_SYNC,
        share_access: SHARE_RWD,
        disposition: FILE_OPEN,
        ..OpenRequest::new(path)
    };
    // Open under `rq` into a private kernel handle so no transient handle ever
    // appears in the caller's user handle table.
    let (kf, _) = KernelFile::open(&req, rq)?;
    let mut std_info = [0u8; 24];
    kf.query_information(FILE_STANDARD_INFORMATION, &mut std_info)
        .map_err(io_err)?;
    let eof = i64::from_le_bytes(std_info[8..16].try_into().unwrap_or([0; 8]));
    let Ok(total) = usize::try_from(eof) else {
        return Err(STATUS_REGISTRY_CORRUPT);
    };
    if total > MAX_HIVE_BYTES {
        return Err(STATUS_REGISTRY_CORRUPT);
    }
    let mut buf = Vec::new();
    if buf.try_reserve_exact(total).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    buf.resize(total, 0);
    let mut off = 0usize;
    while off < total {
        let chunk = (total - off).min(IO_CHUNK);
        match kf.read_at(off as i64, &mut buf[off..off + chunk]) {
            Ok(r) if nt_success(r.status) && r.information > 0 => {
                off += r.information.min(chunk);
            }
            Ok(r) if !nt_success(r.status) => {
                return Err(r.status);
            }
            Ok(_) => {
                return Err(STATUS_REGISTRY_IO_FAILED);
            }
            Err(e) => {
                return Err(io_err(e));
            }
        }
    }
    Ok(buf)
}

/// Write `data` at offset `start` on an open kernel file in chunks,
/// verifying completion status and exact byte counts.
fn write_chunks(file: &KernelFile, start: usize, data: &[u8]) -> Result<(), NTSTATUS> {
    let mut off = 0usize;
    while off < data.len() {
        let chunk = (data.len() - off).min(IO_CHUNK);
        let r = file
            .write_at((start + off) as i64, &data[off..off + chunk])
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

fn flush_checked(file: &KernelFile) -> Result<(), NTSTATUS> {
    let r = file.flush().map_err(io_err)?;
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
    // SAFETY: kernel-internal hive log write on a mounted system hive path.
    let rq = unsafe { Requestor::kernel() };
    let (kf, _) = KernelFile::open(&req, &rq)?;
    write_chunks(&kf, 0, data).and_then(|()| flush_checked(&kf))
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

    // Always open primary hive with `FILE_OPEN_IF` (never `FILE_OVERWRITE_IF`):
    // truncating to 0 bytes before Step 2 writes the dirty base block would
    // destroy recovery if power failed in that window.
    let req = OpenRequest {
        desired_access: GENERIC_RW_SYNC,
        share_access: SHARE_RW,
        disposition: FILE_OPEN_IF,
        ..OpenRequest::new(file_path)
    };
    // SAFETY: kernel-internal atomic hive flush on a mounted hive path.
    let rq = unsafe { Requestor::kernel() };
    let (kf, _) = KernelFile::open(&req, &rq).map_err(|st| (st, true))?;

    let result = (|| -> Result<(), NTSTATUS> {
        // Step 2: Mark primary dirty (`PrimarySequence = new_seq`, `SecondarySequence = prev_seq`).
        let mut dirty_base = [0u8; BASE_BLOCK];
        dirty_base.copy_from_slice(&new_image[..BASE_BLOCK]);
        dirty_base[0x04..0x08].copy_from_slice(&new_seq.to_le_bytes());
        dirty_base[0x08..0x0C].copy_from_slice(&prev_seq.to_le_bytes());
        let sum = checksum(&dirty_base);
        dirty_base[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
        write_chunks(&kf, 0, &dirty_base)?;
        flush_checked(&kf)?;

        // Step 3: Write dirty bin pages and adjust EOF if shrunk or on full rewrite.
        if prev_image.is_none() {
            write_chunks(&kf, BASE_BLOCK, &new_image[BASE_BLOCK..])?;
        } else {
            for r in &dirty {
                let start = BASE_BLOCK + r.offset as usize;
                let end = start + r.size as usize;
                write_chunks(&kf, start, &new_image[start..end])?;
            }
        }
        if prev_image.is_none_or(|prev| prev.len() > new_image.len()) {
            let eof = (new_image.len() as i64).to_le_bytes();
            let r = kf
                .set_information(FILE_END_OF_FILE_INFORMATION, &eof)
                .map_err(io_err)?;
            if !nt_success(r.status) {
                return Err(r.status);
            }
        }
        flush_checked(&kf)?;

        // Step 4: Seal clean primary base block (`PrimarySequence == SecondarySequence == new_seq`).
        write_chunks(&kf, 0, &new_image[..BASE_BLOCK])?;
        flush_checked(&kf)?;
        Ok(())
    })();

    drop(kf);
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
            for u in path.encode_utf16() {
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

/// Resolve an already-captured `OBJECT_ATTRIBUTES` into a full NT path string
/// (supporting `RootDirectory` for both OB directory/file handles and open
/// registry `KeyBody` handles).
fn resolve_captured_oa_path(
    rq: &Requestor<'_>,
    oa: &CapturedObjectAttributes,
) -> Result<String, NTSTATUS> {
    let root = oa.root();
    let rel_str = String::from_utf16_lossy(oa.name().unwrap_or(&[]));
    if root.is_null() {
        return Ok(rel_str);
    }
    let (body, _) = handle::reference_for(root as u64, None, 0, rq)?;
    let prefix = match body.downcast::<super::KeyBody>() {
        Ok(key_ref) => String::from_utf16_lossy(&super::key_path(&key_ref)?),
        Err(other) => other
            .query_name()
            .map(|u| String::from_utf16_lossy(&u))
            .unwrap_or_default(),
    };
    if rel_str.is_empty() {
        Ok(prefix)
    } else if prefix.ends_with('\\') || rel_str.starts_with('\\') {
        try_concat_str(&prefix, &rel_str)
    } else {
        let with_sep = try_concat_str(&prefix, "\\")?;
        try_concat_str(&with_sep, &rel_str)
    }
}

/// Resolve an `OBJECT_ATTRIBUTES` into a full NT path string (supporting
/// `RootDirectory` via `ob::query_name`).
fn resolve_oa_path(
    rq: &Requestor<'_>,
    oa_in: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> Result<String, NTSTATUS> {
    let oa = oa_in.capture_oa()?.ok_or(STATUS_INVALID_PARAMETER)?;
    resolve_captured_oa_path(rq, &oa)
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
    let mut created_any = false;
    let cur = {
        let mut hive = HIVE.lock();
        let mut cur = hive.root().map_err(status)?;
        let stamp = now();
        for part in rel_path.split('\\').filter(|p| !p.is_empty()) {
            let w = wide(part);
            let (child, created) = hive.create(cur, &w).map_err(status)?;
            if created {
                hive.set_last_write(child, stamp).ok();
                hive.set_last_write(cur, stamp).ok();
                created_any = true;
            }
            cur = child;
        }
        if created_any {
            hive.bump_write_seq();
        }
        cur
    };
    if created_any {
        mark_dirty(cur);
    }
    Ok(cur)
}

/// Read a hive file from disk (validating access under `rq`),
/// plus optional `.LOG1`/`.LOG2`, replaying `.LOG1`/`.LOG2` if dirty.
/// Returns `(image, sequence, replayed_count, active_log_slot)`.
fn read_and_recover_hive(
    file_path: &str,
    rq: &Requestor<'_>,
) -> Result<(Vec<u8>, u32, usize, Option<u8>), NTSTATUS> {
    let mut primary = read_nt_file_as(file_path, rq)?;
    let log1 = read_nt_file_as(&format!("{file_path}.LOG1"), rq).ok();
    let log2 = read_nt_file_as(&format!("{file_path}.LOG2"), rq).ok();
    let (replayed, active_slot) =
        match log::replay_with_slot(&mut primary, log1.as_deref(), log2.as_deref()) {
            Ok((n, slot)) => {
                if n > 0 {
                    kprintln!("cm: replayed {n} HvLE log entry(s) for {file_path}");
                }
                (n, slot)
            }
            Err(LogError::BadPrimary) | Err(LogError::MissingLog) | Err(LogError::Corrupt) => {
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
fn stage_regf_image(primary: &[u8]) -> Result<(nk_registry::Hive, KeyId), NTSTATUS> {
    let regf = Regf::parse(primary).map_err(|_| STATUS_REGISTRY_CORRUPT)?;
    let mut staged = nk_registry::Hive::new();
    let staged_root = staged.root().map_err(status)?;
    nk_registry::import(&mut staged, staged_root, &regf).map_err(import_err)?;
    Ok((staged, staged_root))
}

/// Load a hive from `file_path` onto `reg_path` (relative to `\Registry` or
/// full `\Registry\...`), stage-validate it before touching live `HIVE`, graft
/// its contents, and register it in `MOUNTS`. Serialized under `FLUSH_LOCK`
/// against concurrent `NtFlushKey`.
fn load_hive_internal(
    reg_full: &str,
    file_path: &str,
    rq: &Requestor<'_>,
) -> Result<KeyId, NTSTATUS> {
    let rel = strip_registry_root(reg_full)?;
    with_flush_lock(|| {
        let (primary, seq, replayed, active_slot) = read_and_recover_hive(file_path, rq)?;
        let (staged, staged_root) = stage_regf_image(&primary)?;

        let target = create_path_under_root(&rel)?;
        let canonical_reg = format!("\\REGISTRY\\{}", rel.to_ascii_uppercase());
        let reg_path_owned = try_string(&canonical_reg)?;
        let file_path_owned = try_string(file_path)?;
        // When crash recovery replayed `.LOG1`/`.LOG2` in memory, the on-disk primary
        // file is still dirty: leave `last_flushed = None`, mark `dirty = true`, and
        // select the INACTIVE log slot for the next flush so we never overwrite the
        // sole valid recovery log before the primary is sealed.
        let next_log = match active_slot {
            Some(0) => 1,
            _ => 0,
        };
        let (dirty, last_flushed) = if replayed > 0 {
            (true, None)
        } else {
            (false, Some(Arc::new(primary)))
        };
        {
            // Lock order: `MOUNTS` -> `HIVE`. Reject loading onto an already-mounted
            // root, graft the validated hive, and pin `target` in `HIVE` so its
            // `KeyId` can never be freed/reused while present in `MOUNTS`.
            let mut mounts = MOUNTS.lock();
            if mounts.iter().any(|m| m.root == target) {
                return Err(STATUS_OBJECT_NAME_COLLISION);
            }
            mounts
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            let graft_write_seq = {
                let mut hive = HIVE.lock();
                hive.graft(target, &staged, staged_root).map_err(status)?;
                hive.opened(target);
                hive.bump_write_seq()
            };
            mounts.push(MountedHive {
                mount_id: NEXT_MOUNT_ID.fetch_add(1, Ordering::Relaxed),
                root: target,
                reg_path: reg_path_owned,
                file_path: file_path_owned,
                sequence: seq,
                next_log,
                dirty,
                generation: u64::from(dirty),
                flushed_write_seq: if dirty { 0 } else { graft_write_seq },
                last_flushed,
            });
        }
        update_hivelist(&canonical_reg, Some(file_path));
        Ok(target)
    })
}

/// Flush a single mounted hive containing `key`. Caller must hold `FLUSH_LOCK`.
/// Returns `Ok(write_seq)` where `write_seq` is the `HiveState::write_seq` value
/// captured under `HIVE.read()` when the flushed image was serialized (or
/// verified clean).
fn flush_mount_locked(key: KeyId) -> Result<u64, NTSTATUS> {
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
        let log_suffix = if m.next_log == 0 { ".LOG1" } else { ".LOG2" };
        let file_path = try_string(&m.file_path)?;
        let log_path = try_concat_str(&m.file_path, log_suffix)?;
        (
            m.mount_id,
            m.root,
            file_path,
            log_path,
            m.sequence,
            next_seq(m.sequence),
            m.generation,
        )
    };

    let (mount_id, root, file_path, log_path, prev_seq, new_seq, snap_gen) = meta;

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

    // O(1) `Arc` refcount bump under `MOUNTS.read()` (no multi-MiB copy under lock).
    let prev_image = {
        let mounts = MOUNTS.read();
        mounts
            .iter()
            .find(|m| m.root == root && m.mount_id == mount_id)
            .and_then(|m| m.last_flushed.as_ref().map(Arc::clone))
    };

    if let Err((st, log_committed)) = atomic_flush_hive(
        &file_path,
        &log_path,
        prev_seq,
        new_seq,
        prev_image.as_deref().map(Vec::as_slice),
        &new_image,
    ) {
        if log_committed {
            // Step 1 committed `.LOG1`/`.LOG2` and Step 2+ may have dirtied the
            // on-disk primary: alternate `next_log`, advance `sequence` so the
            // next retry uses a strictly fresher sequence, and clear
            // `last_flushed` so the retry writes a full primary image.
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
        // `mark_dirty` is still caught by `flushed_write_seq != HiveState::write_seq`.
        if m.generation == snap_gen {
            m.dirty = false;
        }
        m.last_flushed = Some(Arc::new(new_image));
    }
    Ok(ser_write_seq)
}

/// Flush a single mounted hive by its `root` (or any descendant) `KeyId`.
fn flush_mount_by_key(key: KeyId) -> Result<(), NTSTATUS> {
    with_flush_lock(|| flush_mount_locked(key).map(|_| ()))
}

/// True once `\Registry\Machine\DRIVERS` has been loaded from `\SystemRoot`.
static DRIVERS_HIVE_LOADED: nk_kcore::BootOnce<()> = nk_kcore::BootOnce::new();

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
    // SAFETY: boot-time kernel load of `\SystemRoot\System32\Config\DRIVERS`.
    let rq = unsafe { Requestor::kernel() };
    match load_hive_internal(
        "\\Registry\\Machine\\DRIVERS",
        "\\SystemRoot\\System32\\Config\\DRIVERS",
        &rq,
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
pub(crate) fn initialize_registry(rq: &Requestor<'_>, _boot_condition: u16) -> NtResult {
    require_privilege(SE_TCB_PRIVILEGE, rq)?;
    if REGISTRY_INITIALIZED.try_init(()).is_err() {
        return Ok(NtSuccess::SUCCESS);
    }

    // Bind `\Registry\Machine\SYSTEM` to `\SystemRoot\System32\Config\SYSTEM`
    // if `\SystemRoot` is available in the object namespace. In WinPE (`MININT`)
    // mode Windows keeps `SYSTEM` in-memory only (not backed in `hivelist`).
    let has_sysroot = crate::object::lookup(None, &wide("\\SystemRoot")).is_ok();
    if has_sysroot {
        // SAFETY: `NtInitializeRegistry` mounts the fixed system hives under `\SystemRoot`.
        let krq = unsafe { Requestor::kernel() };
        update_hivelist("\\REGISTRY\\MACHINE\\HARDWARE", Some(""));
        if !super::is_winpe() {
            let sys_path = "\\SystemRoot\\System32\\Config\\SYSTEM";
            with_flush_lock(|| {
                let sys_key = {
                    let hive = HIVE.read();
                    hive.root_id()
                        .and_then(|r| hive.open(r, &wide("MACHINE\\SYSTEM")).ok())
                };
                if let Some(root) = sys_key {
                    let (seq, next_log, last_flushed) = match read_and_recover_hive(sys_path, &krq)
                    {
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
                                            hive.bump_write_seq();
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
                            let lf = if replayed > 0 {
                                None
                            } else {
                                Some(Arc::new(img))
                            };
                            (seq, nl, lf)
                        }
                        Err(_) => (1, 0, None),
                    };
                    {
                        let mut mounts = MOUNTS.lock();
                        if !mounts.iter().any(|m| m.root == root) {
                            // Pin mounted root in `HIVE` (lock order `MOUNTS` -> `HIVE`).
                            HIVE.lock().opened(root);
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
                    flush_mount_locked(root).ok();
                }
            });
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
            if let Err(st) = load_hive_internal(reg, file, &krq) {
                // Missing optional hives are normal in minimal images.
                if st != STATUS_OBJECT_NAME_NOT_FOUND && st != STATUS_OBJECT_PATH_NOT_FOUND {
                    kprintln!("cm: NtInitializeRegistry could not load {file}: {st:#x}");
                }
            }
        }
        load_drivers_hive();
    }

    Ok(NtSuccess::SUCCESS)
}

/// [`NtFlushKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwflushkey):
/// atomically flush the disk-backed hive containing `key_handle` (writing
/// `.LOG1`/`.LOG2` `HvLE` first, then updating primary bins and sequence numbers).
pub(crate) fn flush_key(rq: &Requestor<'_>, key_handle: Handle) -> NtResult {
    let held = key_of::<handle::NoAccess>(rq, key_handle)?;
    flush_mount_by_key(held.key())?;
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
    require_privilege(SE_BACKUP_PRIVILEGE, rq)?;
    let held = key_of::<super::KeyRead>(rq, key_handle)?;
    let file_granted = handle::lookup::<nk_ntabi::io::FILE_OBJECT, crate::io::file::FileWriteData>(
        file_handle,
        rq,
    )?;
    let bytes = {
        let hive = HIVE.read();
        save::save(&hive, held.key(), 1).map_err(save_err)?
    };

    // Wrap the validated `Granted<FILE_OBJECT, FileWriteData>` in a temporary
    // private kernel handle so `write_chunks` / `flush_checked` can write our
    // kernel `bytes` buffer while honoring `rq`'s granted access rights.
    let kf = KernelFile::from_granted(&file_granted, rq)?;
    write_chunks(&kf, 0, &bytes)?;
    let eof = (bytes.len() as i64).to_le_bytes();
    let eof_res = kf
        .set_information(FILE_END_OF_FILE_INFORMATION, &eof)
        .map_err(io_err)?;
    if !nt_success(eof_res.status) {
        return Err(eof_res.status.into());
    }
    flush_checked(&kf)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtLoadKey`: load a REGF hive from `source_file` onto `target_key`.
pub(crate) fn load_key(
    rq: &Requestor<'_>,
    target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
    source_file: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    load_key2(rq, target_key, source_file, 0)
}

/// `NtLoadKey2`: load a REGF hive from `source_file` onto `target_key`.
pub(crate) fn load_key2(
    rq: &Requestor<'_>,
    target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
    source_file: UserIn<'_, OBJECT_ATTRIBUTES>,
    _flags: u32,
) -> NtResult {
    require_privilege(SE_RESTORE_PRIVILEGE, rq)?;
    let reg_path = resolve_oa_path(rq, target_key)?;
    let file_path = resolve_oa_path(rq, source_file)?;
    load_hive_internal(&reg_path, &file_path, rq)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtLoadKeyEx`: load a REGF hive and optionally return a root handle.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_key_ex(
    rq: &Requestor<'_>,
    target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
    source_file: UserIn<'_, OBJECT_ATTRIBUTES>,
    _flags: u32,
    _trust_class_key: Handle,
    _event: Handle,
    desired_access: u32,
    root_handle: UserOut<'_, Handle>,
    io_status: Unsupported,
) -> NtResult {
    io_status.reject_if_present()?;
    require_privilege(SE_RESTORE_PRIVILEGE, rq)?;
    // Capture `target_key` once and reuse the snapshot for both mount resolution
    // and optional root handle opening (avoiding double-fetch).
    let target_oa = target_key.capture_oa()?.ok_or(STATUS_INVALID_PARAMETER)?;
    let reg_path = resolve_captured_oa_path(rq, &target_oa)?;
    let file_path = resolve_oa_path(rq, source_file)?;
    load_hive_internal(&reg_path, &file_path, rq)?;
    if !root_handle.is_null() {
        return super::open_key_captured(rq, root_handle, desired_access, target_oa, 0);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtLoadKey3`: extended `NtLoadKeyEx`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_key3(
    rq: &Requestor<'_>,
    target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
    source_file: UserIn<'_, OBJECT_ATTRIBUTES>,
    flags: u32,
    load_parameters: Unsupported,
    load_parameter_count: u32,
    desired_access: u32,
    root_handle: UserOut<'_, Handle>,
    _reserved: u32,
) -> NtResult {
    if load_parameter_count != 0 {
        load_parameters.reject_if_present()?;
    }
    load_key_ex(
        rq,
        target_key,
        source_file,
        flags,
        Handle::NULL,
        Handle::NULL,
        desired_access,
        root_handle,
        Unsupported::absent(),
    )
}

/// `NtUnloadKey`: flush and unload a mounted hive subtree.
pub(crate) fn unload_key(
    rq: &Requestor<'_>,
    target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    unload_key2(rq, target_key, 0)
}

/// `NtUnloadKey2`: flush and unload a mounted hive subtree (`REG_FORCE_UNLOAD`
/// forces unload even with open handles).
pub(crate) fn unload_key2(
    rq: &Requestor<'_>,
    target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
    flags: u32,
) -> NtResult {
    require_privilege(SE_RESTORE_PRIVILEGE, rq)?;
    let reg_path = resolve_oa_path(rq, target_key)?;
    let rel = strip_registry_root(&reg_path)?;

    with_flush_lock(|| {
        let key = {
            let mounts = MOUNTS.read();
            let hive = HIVE.read();
            let root_id = hive.root_id().ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
            let key = hive.open(root_id, &wide(&rel)).map_err(status)?;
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

        // Flush before unloading; abort if flushing fails so dirty state is not
        // lost. Re-check `HiveState::write_seq` under `HIVE.lock()` before removing the
        // subtree so a concurrent mutation in the flush-to-unload window cannot be
        // silently dropped without reaching disk.
        let force = (flags & REG_FORCE_UNLOAD) != 0;
        const MAX_UNLOAD_RETRIES: usize = 8;
        let mut removed = false;
        for _ in 0..MAX_UNLOAD_RETRIES {
            let flushed_seq = flush_mount_locked(key)?;
            let mut hive = HIVE.lock();
            if hive.write_seq() != flushed_seq {
                continue;
            }
            // Release the `MOUNTS` pin before checking open handles in `remove_subtree`,
            // restoring it if `remove_subtree` fails (e.g. live open handles without force).
            hive.closed(key);
            if let Err(err) = hive.remove_subtree(key, force) {
                hive.opened(key);
                return Err(status(err).into());
            }
            hive.bump_write_seq();
            removed = true;
            break;
        }
        if !removed {
            return Err(nk_ntabi::nt_err!(STATUS_CANNOT_DELETE));
        }

        let removed_reg = {
            let mut mounts = MOUNTS.lock();
            let pos = mounts.iter().position(|m| m.root == key);
            pos.map(|i| mounts.remove(i).reg_path)
        };
        if let Some(reg) = removed_reg {
            update_hivelist(&reg, None);
        }
        Ok(NtSuccess::SUCCESS)
    })
}

/// `NtUnloadKeyEx`: unload a mounted hive subtree and optionally signal `event`.
pub(crate) fn unload_key_ex(
    rq: &Requestor<'_>,
    target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
    event: Handle,
) -> NtResult {
    let ev = if event.is_null() {
        None
    } else {
        Some(handle::lookup::<
            nk_ntabi::ke::KEVENT,
            object::EventModifyState,
        >(event, rq)?)
    };
    let st = unload_key2(rq, target_key, 0)?;
    if let Some(ev) = ev {
        // SAFETY: `ev` is a live `EVENT_TYPE` object (`KEVENT`).
        unsafe { crate::kcore::wait::set_event_raw(ev.as_ptr(), 0) };
    }
    Ok(st)
}
