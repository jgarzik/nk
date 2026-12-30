//! The I/O manager: driver and device objects, IRPs, and the request path
//! from "open this name" to a driver's dispatch routine and back.
//!
//! Objects handed to drivers are allocated from the pool at exactly their
//! Windows size and reached through raw pointers only. A request may be
//! pended and completed later, and cancelled; `doc/design/io.md` says how.

pub(crate) mod build;
pub(crate) mod completion;
pub(crate) mod controller;
pub(crate) mod csq;
pub(crate) mod device;
pub(crate) mod driver;
pub(crate) mod errlog;
pub(crate) mod exports;
pub(crate) mod file;
pub(crate) mod fs;
pub(crate) mod guid;
pub(crate) mod interrupt;
pub(crate) mod irp;
pub(crate) mod irpext;
pub(crate) mod irpinfo;
pub(crate) mod mdl;
pub(crate) mod mount;
pub(crate) mod paging;
pub(crate) mod partition;
pub(crate) mod priority;
pub(crate) mod raw;
pub(crate) mod service;
pub(crate) mod share;
pub(crate) mod shutdown;
pub(crate) mod stack;
pub(crate) mod startio;
pub(crate) mod syscalls;
pub(crate) mod wmi;
pub(crate) mod zwfile;

// Pool tags, as Windows spells its own.

/// File names: the part of a path a device's driver parses.
pub(crate) const TAG_FILE_NAME: u32 = u32::from_le_bytes(*b"IoNm");
pub(crate) const TAG_IRP: u32 = u32::from_le_bytes(*b"Irp ");
/// Buffers the I/O manager allocates for buffered requests.
pub(crate) const TAG_IO_BUFFER: u32 = u32::from_le_bytes(*b"IoSB");

/// Register I/O manager object-type procedures (`DEVICE_TYPE`, `DRIVER_TYPE`,
/// `FILE_TYPE`, `IO_COMPLETION_TYPE`) with the object manager.
pub(crate) fn register_object_types() {
    use crate::object::object::{self, TypeProcedures};
    // SAFETY: called once during single-threaded early boot before concurrent device creation.
    unsafe {
        object::DEVICE_TYPE.register_procedures(TypeProcedures {
            delete: Some(device::deleted),
            parse: Some(file::parse_device),
            security: Some(device::security_procedure),
            delete_at_dispatch: true,
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent driver creation.
    unsafe {
        object::DRIVER_TYPE.register_procedures(TypeProcedures {
            delete: Some(driver::deleted),
            own_front: driver::DRIVER_EXT_FRONT,
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent file creation.
    unsafe {
        object::FILE_TYPE.register_procedures(TypeProcedures {
            close: Some(file::handle_closed),
            delete: Some(file::deleted),
            parse: Some(file::parse_file),
            security: Some(file::security_procedure),
            own_front: file::FILE_EXT_FRONT,
            ..Default::default()
        });
    }
    let completion_kind = object::Kind::<completion::IoCompletion>::new();
    // SAFETY: called once during single-threaded early boot before concurrent completion creation.
    unsafe {
        completion_kind.register(TypeProcedures {
            delete: Some(completion::deleted),
            delete_at_dispatch: true,
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent WMI creation.
    unsafe {
        object::Kind::<wmi::WmiGuidBlock>::new().register(TypeProcedures {
            close: Some(wmi::guid_handle_closed),
            delete: Some(wmi::guid_deleted),
            ..Default::default()
        });
    }
}
