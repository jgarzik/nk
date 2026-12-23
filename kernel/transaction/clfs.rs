//! CLFS-native persistent log backend for the Kernel Transaction Manager (KTM).
//!
//! Resolves Microsoft `clfs.sys` exports dynamically at runtime via
//! `loader::module_export` and owns an open `PLOG_FILE_OBJECT` + marshalling
//! area behind an auto-`Send + Sync` RAII [`ClfsLog`] guard.
//!
//! Every `clfs.sys` invocation goes through `super::call_clfs_status` /
//! `super::clfs_read_first` / `super::clfs_read_next` (wrapping `kcore::seh::call`),
//! and every live `Drop` local across a `clfs.sys` boundary is covered by
//! `kcore::seh::drop_on_unwind`. This module itself contains zero `unsafe` code.

#![deny(unsafe_code)]

use crate::kcore;
use crate::kcore::seh::Reg;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use nk_ntabi::clfs::{
    CLFS_FILE_OPEN_IF, CLFS_FLAG_FORCE_APPEND, CLFS_FLAG_FORCE_FLUSH, CLFS_FLAG_NO_FLAGS,
    CLFS_INFORMATION, CLFS_LSN, CLFS_RECORD_CLIENT, CLFS_RECORD_DATA, CLFS_WRITE_ENTRY,
    ClfsContextForward, ClfsLogBasicInformation,
};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;
use nk_transaction::log::{
    clfs_blf_path, clfs_container_path, clfs_is_multiplexed, clfs_log_stream_name,
    clfs_validate_stream_name,
};

/// Minimum container size for a dedicated CLFS log (512 KiB, per WDK).
const DEDICATED_CONTAINER_BYTES: u64 = 512 * 1024;
/// Minimum container size for a multiplexed CLFS log (1 MiB, per WDK).
const MULTIPLEXED_CONTAINER_BYTES: u64 = 1024 * 1024;
/// Minimum physical container count required for an active CLFS log.
const MIN_CONTAINERS: u32 = 2;
/// Marshalling area I/O block size (64 KiB).
const MARSHALLING_BUFFER_BYTES: u32 = 64 * 1024;
/// `NonPagedPool` (`POOL_TYPE = 0`) for CLFS marshalling I/O buffers.
const POOL_TYPE_NON_PAGED: u32 = 0;

/// Dynamically resolved `clfs.sys` export entry points.
#[derive(Clone, Copy)]
pub(crate) struct ClfsApi {
    pub(crate) create_log_file: usize,
    pub(crate) close_log_file_object: usize,
    pub(crate) add_log_container: usize,
    pub(crate) get_log_file_information: usize,
    pub(crate) query_log_file_information: usize,
    pub(crate) create_marshalling_area: usize,
    pub(crate) delete_marshalling_area: usize,
    pub(crate) reserve_and_append_log: usize,
    pub(crate) flush_to_lsn: usize,
    pub(crate) read_log_record: usize,
    pub(crate) read_next_log_record: usize,
    pub(crate) terminate_read_log: usize,
    pub(crate) advance_log_base: usize,
}

impl ClfsApi {
    /// Resolve all required `clfs.sys` exports when `clfs.sys` is loaded,
    /// pinning the image first via [`crate::loader::ModuleView`] so it cannot
    /// unload while exports are resolved or invoked.
    ///
    /// Returns `None` on configurations where `clfs.sys` is not present (for
    /// example, minimal or non-CLFS boot scenarios), allowing KTM to fall back
    /// cleanly to its direct `KernelFile` WAL.
    pub(crate) fn resolve() -> Option<(Self, crate::loader::ModuleView)> {
        let module = crate::loader::module_named("clfs.sys")?;
        let pin = crate::loader::pin_module(module.base)?;
        let sym = |name: &[u8]| -> Option<usize> {
            let addr = crate::loader::module_export("clfs.sys", name)?;
            usize::try_from(addr).ok().filter(|&v| v != 0)
        };
        let api = Self {
            create_log_file: sym(b"ClfsCreateLogFile")?,
            close_log_file_object: sym(b"ClfsCloseLogFileObject")?,
            add_log_container: sym(b"ClfsAddLogContainer")?,
            get_log_file_information: sym(b"ClfsGetLogFileInformation")?,
            query_log_file_information: sym(b"ClfsQueryLogFileInformation")?,
            create_marshalling_area: sym(b"ClfsCreateMarshallingArea")?,
            delete_marshalling_area: sym(b"ClfsDeleteMarshallingArea")?,
            reserve_and_append_log: sym(b"ClfsReserveAndAppendLog")?,
            flush_to_lsn: sym(b"ClfsFlushToLsn")?,
            read_log_record: sym(b"ClfsReadLogRecord")?,
            read_next_log_record: sym(b"ClfsReadNextLogRecord")?,
            terminate_read_log: sym(b"ClfsTerminateReadLog")?,
            advance_log_base: sym(b"ClfsAdvanceLogBase")?,
        };
        Some((api, pin))
    }
}

/// RAII owner of an open CLFS stream (`PLOG_FILE_OBJECT`) and marshalling area.
///
/// Stores opaque `clfs.sys` handles as `usize` integers alongside a pinned
/// [`crate::loader::ModuleView`] keeping `clfs.sys` mapped until after
/// [`ClfsLog::drop`] finishes closing the marshalling area and log file object.
/// Automatically `Send + Sync` without `unsafe impl Send`/`Sync`.
pub(crate) struct ClfsLog {
    api: ClfsApi,
    log_file: usize,
    marshal: usize,
    container_size: u64,
    // Dropped *after* `ClfsLog::drop` finishes calling into `clfs.sys`.
    _module_pin: crate::loader::ModuleView,
}

/// Helper guard holding partially initialized CLFS handles during [`ClfsLog::open_once`].
///
/// The caller keeps `clfs.sys` pinned via `ModuleView` across the entire
/// lifetime of `OpenGuard` (including on SEH unwind).
struct OpenGuard {
    api: ClfsApi,
    log_file: Cell<usize>,
    marshal: Cell<usize>,
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        let marshal = self.marshal.replace(0);
        if marshal != 0 {
            let _ = super::call_clfs_status_base(self.api.delete_marshalling_area, [marshal]);
        }
        let log_file = self.log_file.replace(0);
        if log_file != 0 {
            let _ = super::call_clfs_status_base(self.api.close_log_file_object, [log_file]);
        }
    }
}

/// RAII guard closing an active `ClfsReadLogRecord` cursor on return or SEH unwind.
struct ReadCursorGuard {
    terminate_fn: usize,
    ctx: Cell<usize>,
}

impl Drop for ReadCursorGuard {
    fn drop(&mut self) {
        let ctx = self.ctx.replace(0);
        if ctx != 0 {
            let _ = super::call_clfs_status_base(self.terminate_fn, [ctx]);
        }
    }
}

impl Drop for ClfsLog {
    fn drop(&mut self) {
        let marshal = core::mem::replace(&mut self.marshal, 0);
        if marshal != 0 {
            let _ = super::call_clfs_status_base(self.api.delete_marshalling_area, [marshal]);
        }
        let log_file = core::mem::replace(&mut self.log_file, 0);
        if log_file != 0 {
            let _ = super::call_clfs_status_base(self.api.close_log_file_object, [log_file]);
        }
    }
}

/// Build a `UNICODE_STRING` view over a live UTF-16 slice.
fn unicode_view(units: &[u16]) -> Result<UNICODE_STRING, NTSTATUS> {
    let byte_len =
        u16::try_from(units.len().saturating_mul(2)).map_err(|_| STATUS_NAME_TOO_LONG)?;
    Ok(UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: units.as_ptr().cast_mut(),
    })
}

/// Query [`CLFS_INFORMATION`] for an open `PLOG_FILE_OBJECT`.
fn query_info_raw(api: &ClfsApi, log_file: usize) -> Result<CLFS_INFORMATION, NTSTATUS> {
    const INFO_LEN: u32 = 0x78;
    const {
        assert!(size_of::<CLFS_INFORMATION>() == INFO_LEN as usize);
    }
    let mut info = CLFS_INFORMATION::default();
    let mut cb = INFO_LEN;
    let st = super::call_clfs_status(
        api.query_log_file_information,
        [
            log_file,
            ClfsLogBasicInformation as usize,
            0,
            0,
            core::ptr::from_mut(&mut info).to_reg(),
            core::ptr::from_mut(&mut cb).to_reg(),
        ],
    );
    if nt_success(st) {
        return Ok(info);
    }
    // Fallback to `ClfsGetLogFileInformation` if `ClfsQueryLogFileInformation`
    // returned an unexpected class error.
    let mut cb2 = INFO_LEN;
    let st2 = super::call_clfs_status(
        api.get_log_file_information,
        [
            log_file,
            core::ptr::from_mut(&mut info).to_reg(),
            core::ptr::from_mut(&mut cb2).to_reg(),
        ],
    );
    if nt_success(st2) { Ok(info) } else { Err(st) }
}

/// Verify that a `UserMode` caller supplied a well-formed CLFS stream name and
/// has access both to the parent directory and to any pre-existing `.blf` or
/// container files before kernel-mode `clfs.sys` creates/opens them on its
/// behalf.
fn check_user_log_access(
    user_rq: Option<&crate::syscall::capture::Requestor<'_>>,
    stream_name: &[u16],
) -> Result<(), NTSTATUS> {
    let Some(rq) = user_rq.filter(|r| r.is_user()) else {
        return Ok(());
    };
    if !clfs_validate_stream_name(stream_name) {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    let blf_path = clfs_blf_path(stream_name);
    let Some(slash) = blf_path.iter().rposition(|&c| c == u16::from(b'\\')) else {
        return Err(STATUS_OBJECT_NAME_INVALID);
    };
    let parent = &blf_path[..=slash];
    let dir_req = crate::io::file::OpenRequest {
        // FILE_LIST_DIRECTORY | FILE_ADD_FILE | SYNCHRONIZE
        desired_access: 0x0001 | 0x0002 | 0x0010_0000,
        share_access: 0x7,
        disposition: 1,              // FILE_OPEN
        create_options: 0x01 | 0x20, // FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
        ..crate::io::file::OpenRequest::new("")
    };
    let extra = crate::io::file::Extra {
        location_flags: nk_ntabi::io::SL_FORCE_ACCESS_CHECK,
        force_kernel_handle: true,
        ..Default::default()
    };
    let (dir_kf, _) = crate::io::file::KernelFile::open_wide(&dir_req, parent, &extra, rq)?;
    drop(dir_kf);

    // If the target `.blf` or default containers already exist in a shared
    // directory, verify the caller's token is allowed read/write access on the
    // existing files rather than letting kernel-mode `ClfsCreateLogFile` bypass
    // their DACLs.
    let file_req = crate::io::file::OpenRequest {
        // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
        desired_access: 0x8000_0000 | 0x4000_0000 | 0x0010_0000,
        share_access: 0x7,
        disposition: 1,              // FILE_OPEN
        create_options: 0x40 | 0x20, // FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
        ..crate::io::file::OpenRequest::new("")
    };
    let cont0 = clfs_container_path(stream_name, 0);
    let cont1 = clfs_container_path(stream_name, 1);
    for probe in [&blf_path, &cont0, &cont1] {
        match crate::io::file::KernelFile::open_wide(&file_req, probe, &extra, rq) {
            Ok((kf, _)) => drop(kf),
            Err(e) if e == nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND) => {}
            Err(st) => return Err(st.as_raw()),
        }
    }
    Ok(())
}

impl ClfsLog {
    /// Perform one open + container-provisioning + marshalling-area setup pass
    /// while the caller keeps `clfs.sys` pinned in `pin_cell`.
    fn open_once(
        api: ClfsApi,
        pin_cell: &RefCell<Option<crate::loader::ModuleView>>,
        stream_name: &[u16],
        default_container_bytes: u64,
    ) -> Result<(Self, u64, u64), NTSTATUS> {
        let guard = OpenGuard {
            api,
            log_file: Cell::new(0),
            marshal: Cell::new(0),
        };
        let cont_path_cell: RefCell<Vec<u16>> = RefCell::new(Vec::new());

        kcore::seh::drop_on_unwind((guard, cont_path_cell), |(guard, cont_path_cell)| {
            let us = unicode_view(stream_name)?;
            let mut log_file: usize = 0;
            // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
            const DESIRED_ACCESS: usize = 0x8000_0000 | 0x4000_0000 | 0x0010_0000;
            // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            const SHARE_ALL: usize = 0x7;
            const FILE_ATTRIBUTE_NORMAL: usize = 0x80;
            let st = super::call_clfs_status(
                api.create_log_file,
                [
                    core::ptr::from_mut(&mut log_file).to_reg(),
                    core::ptr::from_ref(&us).to_reg(),
                    DESIRED_ACCESS,
                    SHARE_ALL,
                    0,
                    CLFS_FILE_OPEN_IF as usize,
                    0,
                    FILE_ATTRIBUTE_NORMAL,
                    CLFS_FLAG_NO_FLAGS as usize,
                    0,
                    0,
                ],
            );
            if !nt_success(st) || log_file == 0 {
                return Err(if nt_success(st) {
                    STATUS_UNSUCCESSFUL
                } else {
                    st
                });
            }
            guard.log_file.set(log_file);

            let mut info = query_info_raw(&api, log_file)?;
            let mut cont_size = if info.ContainerSize > 0 {
                info.ContainerSize
            } else {
                default_container_bytes
            };
            if info.TotalContainers < MIN_CONTAINERS {
                let needed = MIN_CONTAINERS - info.TotalContainers;
                let mut added = 0u32;
                let mut next_idx = info.TotalContainers;
                let mut retries = 0u32;
                while added < needed {
                    let path = clfs_container_path(stream_name, next_idx);
                    *cont_path_cell.borrow_mut() = path;
                    let cont_us = {
                        let borrow = cont_path_cell.borrow();
                        unicode_view(&borrow)?
                    };
                    let st_add = super::call_clfs_status(
                        api.add_log_container,
                        [
                            log_file,
                            core::ptr::from_mut(&mut cont_size).to_reg(),
                            core::ptr::from_ref(&cont_us).to_reg(),
                        ],
                    );
                    if nt_success(st_add) {
                        added += 1;
                        next_idx = next_idx.saturating_add(1);
                    } else if st_add == STATUS_OBJECT_NAME_COLLISION && retries < 16 {
                        retries += 1;
                        next_idx = next_idx.saturating_add(1);
                    } else {
                        return Err(st_add);
                    }
                }
                info = query_info_raw(&api, log_file)?;
            }

            let mut marshal: usize = 0;
            let st_m = super::call_clfs_status(
                api.create_marshalling_area,
                [
                    log_file,
                    POOL_TYPE_NON_PAGED as usize,
                    0,
                    0,
                    MARSHALLING_BUFFER_BYTES as usize,
                    2,
                    2,
                    core::ptr::from_mut(&mut marshal).to_reg(),
                ],
            );
            if !nt_success(st_m) || marshal == 0 {
                return Err(if nt_success(st_m) {
                    STATUS_UNSUCCESSFUL
                } else {
                    st_m
                });
            }
            guard.marshal.set(marshal);

            let base_lsn = if info.BaseLsn.is_valid() {
                info.BaseLsn.Internal
            } else {
                0
            };
            let last_lsn = if info.LastLsn.is_valid() {
                info.LastLsn.Internal
            } else {
                0
            };
            let container_size = if info.ContainerSize > 0 {
                info.ContainerSize
            } else {
                cont_size
            };

            // Claim the `clfs.sys` module pin *before* disarming `OpenGuard` so
            // any early error still closes `marshal` and `log_file`.
            let owned_pin = pin_cell.borrow_mut().take().ok_or(STATUS_UNSUCCESSFUL)?;
            let owned_log = guard.log_file.replace(0);
            let owned_marshal = guard.marshal.replace(0);
            Ok((
                Self {
                    api,
                    log_file: owned_log,
                    marshal: owned_marshal,
                    container_size,
                    _module_pin: owned_pin,
                },
                base_lsn,
                last_lsn,
            ))
        })
    }

    /// Open or create a CLFS log stream, provisioning at least 2 physical
    /// containers if the log has none yet, and attach a marshalling area.
    ///
    /// Returns `(ClfsLog, initial_base_lsn, initial_last_lsn)`.
    pub(crate) fn open(
        api: ClfsApi,
        module_pin: crate::loader::ModuleView,
        user_rq: Option<&crate::syscall::capture::Requestor<'_>>,
        raw_log_name: &[u16],
    ) -> Result<(Self, u64, u64), NTSTATUS> {
        if kcore::irql::current() > kcore::irql::PASSIVE_LEVEL {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let stream_name = clfs_log_stream_name(raw_log_name);
        check_user_log_access(user_rq, &stream_name)?;
        let is_mux = clfs_is_multiplexed(&stream_name);
        let default_container_bytes = if is_mux {
            MULTIPLEXED_CONTAINER_BYTES
        } else {
            DEDICATED_CONTAINER_BYTES
        };

        let pin_cell = RefCell::new(Some(module_pin));
        kcore::seh::drop_on_unwind((pin_cell, stream_name), |(pin_cell, stream_name)| {
            // `clfs.sys` queues a `DelayedWorkQueue` `IO_WORKITEM` holding an
            // `AddRef` on `CClfsLogFcbPhysical` during `ClfsDeleteMarshallingArea`.
            // If a caller immediately reopens a log whose prior TM closed after
            // a media/dismount write failure, `ClfsCreateLogFile` attaches to
            // the dying FCB and `ClfsCreateMarshallingArea` (or `ClfsCreateLogFile`)
            // transiently returns `STATUS_LOG_STATE_INVALID` until that worker
            // finishes calling `Release()`. Dropping `OpenGuard` inside
            // `open_once` closes the handle before sleeping so the dying FCB
            // can tear down cleanly; genuinely invalid logs still fail with
            // `STATUS_LOG_STATE_INVALID`.
            const REOPEN_RETRIES: u32 = 40;
            const REOPEN_DELAY_100NS: i64 = -50_000; // 5 ms
            for attempt in 0..=REOPEN_RETRIES {
                match Self::open_once(api, pin_cell, stream_name, default_container_bytes) {
                    Ok(opened) => return Ok(opened),
                    Err(STATUS_LOG_STATE_INVALID) if attempt < REOPEN_RETRIES => {
                        kcore::wait::delay(REOPEN_DELAY_100NS);
                    }
                    Err(st) => return Err(st),
                }
            }
            Err(STATUS_LOG_STATE_INVALID)
        })
    }

    /// Return the configured container size in bytes for this CLFS log.
    #[allow(dead_code)]
    pub(crate) fn container_size(&self) -> u64 {
        self.container_size
    }

    /// Query fresh [`CLFS_INFORMATION`] from `clfs.sys`.
    pub(crate) fn query_info(&self) -> Result<CLFS_INFORMATION, NTSTATUS> {
        query_info_raw(&self.api, self.log_file)
    }

    /// Append a single data record payload to this CLFS stream and durably
    /// flush it to stable storage, returning the assigned LSN.
    pub(crate) fn append_bytes(&self, payload: &[u8]) -> Result<u64, NTSTATUS> {
        let byte_len = u32::try_from(payload.len()).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let entry = CLFS_WRITE_ENTRY {
            Buffer: payload.as_ptr().cast_mut().cast(),
            ByteLength: byte_len,
            _pad: 0,
        };
        let mut out_lsn = CLFS_LSN::NULL;
        let st = super::call_clfs_status(
            self.api.reserve_and_append_log,
            [
                self.marshal,
                core::ptr::from_ref(&entry).to_reg(),
                1,
                0,
                0,
                0,
                0,
                (CLFS_FLAG_FORCE_APPEND | CLFS_FLAG_FORCE_FLUSH) as usize,
                core::ptr::from_mut(&mut out_lsn).to_reg(),
            ],
        );
        if !nt_success(st) {
            return Err(st);
        }
        let mut last_flushed = CLFS_LSN::NULL;
        let st_flush = super::call_clfs_status(
            self.api.flush_to_lsn,
            [
                self.marshal,
                core::ptr::from_ref(&out_lsn).to_reg(),
                core::ptr::from_mut(&mut last_flushed).to_reg(),
            ],
        );
        if !nt_success(st_flush) {
            return Err(st_flush);
        }
        Ok(out_lsn.Internal)
    }

    /// Sequentially read all data records in this stream from `BaseLsn` forward,
    /// returning `(records, base_lsn, last_lsn)`.
    pub(crate) fn read_all_records(&self) -> Result<(Vec<Vec<u8>>, u64, u64), NTSTATUS> {
        let info = self.query_info()?;
        if !info.LastLsn.is_valid() {
            return Ok((Vec::new(), 0, 0));
        }
        let base_lsn = if info.BaseLsn.is_valid() {
            info.BaseLsn.Internal
        } else {
            0
        };
        let info_last_lsn = info.LastLsn.Internal;

        let cursor_guard = ReadCursorGuard {
            terminate_fn: self.api.terminate_read_log,
            ctx: Cell::new(0),
        };
        let records_cell: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::new());

        kcore::seh::drop_on_unwind(
            (cursor_guard, records_cell),
            |(cursor_guard, records_cell)| {
                let mut first_lsn = CLFS_LSN { Internal: base_lsn };
                let mut read_ctx: usize = 0;
                // Track the actual LSN of the last record read (since `info.LastLsn`
                // is CLFS's next-append tail LSN, one sector past the last written
                // record). Fall back to `info_last_lsn` only if no record LSN was observed.
                let mut max_lsn: u64 = 0;
                let mut total_bytes: usize = 0;
                match super::clfs_read_first(
                    self.api.read_log_record,
                    self.marshal,
                    &mut first_lsn,
                    ClfsContextForward,
                    &mut read_ctx,
                ) {
                    Ok(Some((rec_type, data))) => {
                        if read_ctx != 0 {
                            cursor_guard.ctx.set(read_ctx);
                        }
                        if (rec_type & CLFS_RECORD_DATA) != 0 {
                            total_bytes = total_bytes
                                .checked_add(data.len())
                                .filter(|&n| n <= super::MAX_LOG_BYTES)
                                .ok_or(nk_ntabi::nt_err!(STATUS_LOG_FULL))?;
                            let mut recs = records_cell.borrow_mut();
                            recs.try_reserve(1)
                                .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                            recs.push(data);
                        }
                        if first_lsn.is_valid() {
                            max_lsn = max_lsn.max(first_lsn.Internal);
                        }
                    }
                    Ok(None) => {
                        if read_ctx != 0 {
                            cursor_guard.ctx.set(read_ctx);
                        }
                        let empty_last = if base_lsn != 0 {
                            base_lsn
                        } else {
                            info_last_lsn
                        };
                        return Ok((Vec::new(), base_lsn, empty_last));
                    }
                    Err(st) => {
                        if read_ctx != 0 {
                            cursor_guard.ctx.set(read_ctx);
                        }
                        return Err(st);
                    }
                }

                if read_ctx != 0 {
                    loop {
                        let mut rec_type = CLFS_RECORD_CLIENT;
                        let mut cur_lsn = CLFS_LSN::NULL;
                        match super::clfs_read_next(
                            self.api.read_next_log_record,
                            read_ctx,
                            &mut rec_type,
                            &mut cur_lsn,
                        ) {
                            Ok(Some(data)) => {
                                if (rec_type & CLFS_RECORD_DATA) != 0 {
                                    total_bytes = total_bytes
                                        .checked_add(data.len())
                                        .filter(|&n| n <= super::MAX_LOG_BYTES)
                                        .ok_or(nk_ntabi::nt_err!(STATUS_LOG_FULL))?;
                                    let mut recs = records_cell.borrow_mut();
                                    recs.try_reserve(1).map_err(|_| {
                                        nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)
                                    })?;
                                    recs.push(data);
                                }
                                if cur_lsn.is_valid() {
                                    max_lsn = max_lsn.max(cur_lsn.Internal);
                                }
                            }
                            Ok(None) => break,
                            Err(st) => return Err(st),
                        }
                    }
                }

                let records = core::mem::take(&mut *records_cell.borrow_mut());
                let final_last_lsn = if max_lsn != 0 { max_lsn } else { info_last_lsn };
                Ok::<_, NtError>((records, base_lsn, final_last_lsn))
            },
        )
        .map_err(NtError::as_raw)
    }

    /// Advance this stream's base LSN so CLFS can recycle earlier containers.
    pub(crate) fn advance_base(&self, target_lsn: u64) -> Result<(), NTSTATUS> {
        let lsn = CLFS_LSN {
            Internal: target_lsn,
        };
        if !lsn.is_valid() {
            return Ok(());
        }
        let st = super::call_clfs_status(
            self.api.advance_log_base,
            [self.marshal, core::ptr::from_ref(&lsn).to_reg(), 0],
        );
        if nt_success(st) { Ok(()) } else { Err(st) }
    }
}
