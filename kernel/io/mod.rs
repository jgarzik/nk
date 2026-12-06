//! The I/O manager: driver and device objects, IRPs, and the request path
//! from "open this name" to a driver's dispatch routine and back.
//!
//! Objects handed to drivers are allocated from the pool at exactly their
//! Windows size and reached through raw pointers only. A request may be
//! pended and completed later, and cancelled; `doc/design/io.md` says how.

pub mod build;
pub mod completion;
pub mod controller;
pub mod csq;
pub mod device;
pub mod driver;
pub mod errlog;
pub mod file;
pub mod fs;
pub mod guid;
pub mod interrupt;
pub mod irp;
pub mod irpext;
pub mod irpinfo;
pub mod mdl;
pub mod mount;
pub mod paging;
pub mod partition;
pub mod priority;
pub mod raw;
pub mod remlock;
pub mod secure;
pub mod service;
pub mod share;
pub mod shutdown;
pub mod stack;
pub mod startio;
pub mod symlink;
pub mod wmi;
pub mod zwfile;

// Pool tags, as Windows spells its own.

/// File names: the part of a path a device's driver parses.
pub const TAG_FILE_NAME: u32 = u32::from_le_bytes(*b"IoNm");
pub const TAG_IRP: u32 = u32::from_le_bytes(*b"Irp ");
/// Buffers the I/O manager allocates for buffered requests.
pub const TAG_IO_BUFFER: u32 = u32::from_le_bytes(*b"IoSB");

/// Register I/O manager object-type procedures (`DEVICE_TYPE`, `DRIVER_TYPE`,
/// `FILE_TYPE`, `IO_COMPLETION_TYPE`) with the object manager.
pub fn register_object_types() {
    use crate::ob::object::{self, TypeProcedures};
    // SAFETY: called once during single-threaded early boot before concurrent I/O object creation.
    unsafe {
        object::DEVICE_TYPE.register_procedures(TypeProcedures {
            delete: Some(device::deleted),
            parse: Some(file::parse_device),
            security: Some(device::security_procedure),
            delete_at_dispatch: true,
            ..Default::default()
        });
        object::DRIVER_TYPE.register_procedures(TypeProcedures {
            delete: Some(driver::deleted),
            own_front: driver::DRIVER_EXT_FRONT,
            ..Default::default()
        });
        object::FILE_TYPE.register_procedures(TypeProcedures {
            close: Some(file::handle_closed),
            delete: Some(file::deleted),
            parse: Some(file::parse_file),
            own_front: file::FILE_EXT_FRONT,
            ..Default::default()
        });
        object::Kind::<completion::IoCompletion>::new().register(TypeProcedures {
            delete: Some(completion::deleted),
            delete_at_dispatch: true,
            ..Default::default()
        });
    }
    object::Kind::<wmi::WmiGuidBlock>::new().register_plain();
}
