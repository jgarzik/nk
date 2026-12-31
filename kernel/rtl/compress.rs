//! Kernel wrappers for NT runtime compression and decompression (`Rtl*Compress*`,
//! `Rtl*Decompress*`), streaming directly over [`ForeignSlice`] /
//! [`ForeignSliceMut`] into the pure `lib/rtl/compress.rs` engine with zero
//! staging buffer allocations.

#![deny(unsafe_code)]
#![allow(non_snake_case)]

use crate::lib::rtl::compress::{self, CompressError};
use nk_ntabi::status::{
    NTSTATUS, STATUS_BAD_COMPRESSION_BUFFER, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
    STATUS_UNSUPPORTED_COMPRESSION,
};

#[expect(
    clippy::cast_possible_truncation,
    reason = "DEFAULT_CHUNK_SIZE is 4096"
)]
pub(super) const DEFAULT_CHUNK_SIZE_U32: u32 = compress::DEFAULT_CHUNK_SIZE as u32;

pub(super) fn map_err(e: CompressError) -> NTSTATUS {
    match e {
        CompressError::InvalidParameter => STATUS_INVALID_PARAMETER,
        CompressError::UnsupportedCompression => STATUS_UNSUPPORTED_COMPRESSION,
        CompressError::NotSupported => STATUS_NOT_SUPPORTED,
        CompressError::BufferTooSmall => STATUS_BUFFER_TOO_SMALL,
        CompressError::BadBuffer => STATUS_BAD_COMPRESSION_BUFFER,
        CompressError::InsufficientResources => STATUS_INSUFFICIENT_RESOURCES,
    }
}

pub(super) fn finish_decompress(
    res: Result<usize, compress::CompressError>,
) -> Result<u32, NTSTATUS> {
    match res {
        Ok(written) => {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "written bytes cannot exceed u32 uncompressed_buffer_size"
            )]
            let written = written as u32;
            Ok(written)
        }
        Err(e) => Err(map_err(e)),
    }
}
