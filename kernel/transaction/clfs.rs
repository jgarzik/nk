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
    CLFS_FLAG_FORCE_APPEND, CLFS_FLAG_FORCE_FLUSH, CLFS_FLAG_NO_FLAGS, CLFS_INFORMATION, CLFS_LSN,
    CLFS_RECORD_CLIENT, CLFS_RECORD_DATA, CLFS_WRITE_ENTRY, ClfsContextForward,
    ClfsLogBasicInformation,
};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;
use nk_transaction::log::{clfs_container_path, clfs_is_multiplexed, clfs_log_stream_name};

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
    /// Resolve all required `clfs.sys` exports when `clfs.sys` is loaded.
    ///
    /// Returns `None` on configurations where `clfs.sys` is not present (for
    /// example, minimal or non-CLFS boot scenarios), allowing KTM to fall back
    /// cleanly to its direct `KernelFile` WAL.
    pub(crate) fn resolve() -> Option<Self> {
        let sym = |name: &[u8]| -> Option<usize> {
            let addr = crate::loader::module_export("clfs.sys", name)?;
            usize::try_from(addr).ok().filter(|&v| v != 0)
        };
        Some(Self {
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
        })
    }
}

/// RAII owner of an open CLFS stream (`PLOG_FILE_OBJECT`) and marshalling area.
///
/// Stores opaque `clfs.sys` handles as `usize` integers so `ClfsLog` is
/// automatically `Send + Sync` without `unsafe impl Send`/`Sync` or provenance
/// casts. Dropping `ClfsLog` deletes the marshalling area and closes the log
/// file object.
pub(crate) struct ClfsLog {
    api: ClfsApi,
    log_file: usize,
    marshal: usize,
    container_size: u64,
}

/// Helper guard holding partially initialized CLFS handles during [`ClfsLog::open`].
struct OpenGuard {
    api: ClfsApi,
    log_file: Cell<usize>,
    marshal: Cell<usize>,
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        let marshal = self.marshal.replace(0);
        if marshal != 0 {
            let _ = super::call_clfs_status(self.api.delete_marshalling_area, [marshal]);
        }
        let log_file = self.log_file.replace(0);
        if log_file != 0 {
            let _ = super::call_clfs_status(self.api.close_log_file_object, [log_file]);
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
            let _ = super::call_clfs_status(self.terminate_fn, [ctx]);
        }
    }
}

impl Drop for ClfsLog {
    fn drop(&mut self) {
        let marshal = core::mem::replace(&mut self.marshal, 0);
        if marshal != 0 {
            let _ = super::call_clfs_status(self.api.delete_marshalling_area, [marshal]);
        }
        let log_file = core::mem::replace(&mut self.log_file, 0);
        if log_file != 0 {
            let _ = super::call_clfs_status(self.api.close_log_file_object, [log_file]);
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

/// Verify that a `UserMode` caller has access to the parent directory of the
/// target CLFS physical log before kernel-mode `clfs.sys` creates/opens files
/// on its behalf.
fn check_user_log_access(
    user_rq: Option<&crate::syscall::capture::Requestor<'_>>,
    stream_name: &[u16],
) -> Result<(), NTSTATUS> {
    let Some(rq) = user_rq.filter(|r| r.is_user()) else {
        return Ok(());
    };
    // Derive the base physical path (`\??\C:\KTM` from `LOG:\??\C:\KTM` or
    // `LOG:\??\C:\MIXED::KTM`), then slice up to and including the last `\`.
    let cont0 = clfs_container_path(stream_name, 0);
    let Some(slash) = cont0.iter().rposition(|&c| c == u16::from(b'\\')) else {
        return Err(STATUS_OBJECT_NAME_INVALID);
    };
    let parent = &cont0[..=slash];
    let req = crate::io::file::OpenRequest {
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
    let (dir_kf, _) = crate::io::file::KernelFile::open_wide(&req, parent, &extra, rq)?;
    drop(dir_kf);
    Ok(())
}

impl ClfsLog {
    /// Open or create a CLFS log stream, provisioning at least 2 physical
    /// containers if the log has none yet, and attach a marshalling area.
    ///
    /// Returns `(ClfsLog, initial_base_lsn, initial_last_lsn)`.
    pub(crate) fn open(
        api: ClfsApi,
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

        let guard = OpenGuard {
            api,
            log_file: Cell::new(0),
            marshal: Cell::new(0),
        };
        let cont_path_cell: RefCell<Vec<u16>> = RefCell::new(Vec::new());

        kcore::seh::drop_on_unwind(
            (guard, stream_name, cont_path_cell),
            |(guard, stream_name, cont_path_cell)| {
                let us = unicode_view(stream_name)?;
                let mut log_file: usize = 0;
                // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
                const DESIRED_ACCESS: usize = 0x8000_0000 | 0x4000_0000 | 0x0010_0000;
                // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
                const SHARE_ALL: usize = 0x7;
                // NT `FILE_OPEN_IF` (3) and `FILE_ATTRIBUTE_NORMAL` (0x80).
                const FILE_OPEN_IF: usize = 3;
                const FILE_ATTRIBUTE_NORMAL: usize = 0x80;
                let st = super::call_clfs_status(
                    api.create_log_file,
                    [
                        core::ptr::from_mut(&mut log_file).to_reg(),
                        core::ptr::from_ref(&us).to_reg(),
                        DESIRED_ACCESS,
                        SHARE_ALL,
                        0,
                        FILE_OPEN_IF,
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
                    for idx in info.TotalContainers..MIN_CONTAINERS {
                        let path = clfs_container_path(stream_name, idx);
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
                        if !nt_success(st_add) {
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

                // Disarm `OpenGuard` and transfer ownership into `ClfsLog`.
                let owned_log = guard.log_file.replace(0);
                let owned_marshal = guard.marshal.replace(0);
                Ok((
                    Self {
                        api,
                        log_file: owned_log,
                        marshal: owned_marshal,
                        container_size,
                    },
                    base_lsn,
                    last_lsn,
                ))
            },
        )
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
                            records_cell.borrow_mut().push(data);
                        }
                        if first_lsn.is_valid() {
                            max_lsn = max_lsn.max(first_lsn.Internal);
                        }
                    }
                    Ok(None) => {
                        if read_ctx != 0 {
                            cursor_guard.ctx.set(read_ctx);
                        }
                        return Ok((Vec::new(), base_lsn, 0));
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
                                    records_cell.borrow_mut().push(data);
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
                Ok((records, base_lsn, final_last_lsn))
            },
        )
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
