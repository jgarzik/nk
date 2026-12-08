//! Kernel wrappers for NT runtime compression and decompression (`Rtl*Compress*`,
//! `Rtl*Decompress*`), streaming directly over [`ForeignSlice`] /
//! [`ForeignSliceMut`] into the pure `lib/rtl/compress.rs` engine with zero
//! staging buffer allocations.

#![allow(non_snake_case)]

use crate::foreign::{ForeignSlice, ForeignSliceMut};
use core::ffi::c_void;
use nk_ntabi::status::{
    NTSTATUS, STATUS_BAD_COMPRESSION_BUFFER, STATUS_BUFFER_ALL_ZEROS, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
    STATUS_UNSUPPORTED_COMPRESSION,
};
use nk_rtl::compress::{self, CompressError};

#[expect(
    clippy::cast_possible_truncation,
    reason = "DEFAULT_CHUNK_SIZE is 4096"
)]
const DEFAULT_CHUNK_SIZE_U32: u32 = compress::DEFAULT_CHUNK_SIZE as u32;

fn map_err(e: CompressError) -> NTSTATUS {
    match e {
        CompressError::InvalidParameter => STATUS_INVALID_PARAMETER,
        CompressError::UnsupportedCompression => STATUS_UNSUPPORTED_COMPRESSION,
        CompressError::NotSupported => STATUS_NOT_SUPPORTED,
        CompressError::BufferTooSmall => STATUS_BUFFER_TOO_SMALL,
        CompressError::BadBuffer => STATUS_BAD_COMPRESSION_BUFFER,
        CompressError::InsufficientResources => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// `RtlGetCompressionWorkSpaceSize`: query required workspace sizes for a
/// compression format and engine.
///
/// # Safety
/// `compress_buffer_ws` and `compress_fragment_ws` must be valid writable pointers.
pub(crate) unsafe extern "system" fn RtlGetCompressionWorkSpaceSize(
    compression_format_and_engine: u16,
    compress_buffer_ws: *mut u32,
    compress_fragment_ws: *mut u32,
) -> NTSTATUS {
    match compress::workspace_size(compression_format_and_engine) {
        Ok((buf_ws, frag_ws)) => {
            if !compress_buffer_ws.is_null() {
                // SAFETY: caller-provided writable pointer.
                unsafe { compress_buffer_ws.write(buf_ws) };
            }
            if !compress_fragment_ws.is_null() {
                // SAFETY: caller-provided writable pointer.
                unsafe { compress_fragment_ws.write(frag_ws) };
            }
            STATUS_SUCCESS
        }
        Err(e) => map_err(e),
    }
}

/// `RtlCompressBuffer`: compress `uncompressed_buffer` into `compressed_buffer`.
///
/// # Safety
/// Buffer pointers must be valid for their respective byte lengths, and
/// `final_compressed_size` must be writable when non-null.
pub(crate) unsafe extern "system" fn RtlCompressBuffer(
    compression_format_and_engine: u16,
    uncompressed_buffer: *const u8,
    uncompressed_buffer_size: u32,
    compressed_buffer: *mut u8,
    compressed_buffer_size: u32,
    uncompressed_chunk_size: u32,
    final_compressed_size: *mut u32,
    _work_space: *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `uncompressed_buffer` is readable for `uncompressed_buffer_size` bytes.
    let Some(src) =
        (unsafe { ForeignSlice::from_raw(uncompressed_buffer, uncompressed_buffer_size as usize) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `compressed_buffer` is writable for `compressed_buffer_size` bytes.
    let Some(mut dst) =
        (unsafe { ForeignSliceMut::from_raw(compressed_buffer, compressed_buffer_size as usize) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    match compress::compress_buffer_io(
        compression_format_and_engine,
        &src,
        &mut dst,
        uncompressed_chunk_size,
    ) {
        Ok(outcome) => {
            if !final_compressed_size.is_null() {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "written bytes cannot exceed u32 compressed_buffer_size"
                )]
                let written = outcome.written as u32;
                // SAFETY: caller-provided writable pointer.
                unsafe { final_compressed_size.write(written) };
            }
            if outcome.all_zeros {
                STATUS_BUFFER_ALL_ZEROS
            } else {
                STATUS_SUCCESS
            }
        }
        Err(e) => map_err(e),
    }
}

fn finish_decompress(res: Result<usize, compress::CompressError>) -> Result<u32, NTSTATUS> {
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

/// `RtlDecompressBufferEx2`: decompress `compressed_buffer` into
/// `uncompressed_buffer` with explicit chunk size and workspace.
///
/// # Safety
/// Buffer pointers must be valid for their lengths and `final_uncompressed_size`
/// must be writable when non-null.
pub(crate) unsafe extern "system" fn RtlDecompressBufferEx2(
    compression_format: u16,
    uncompressed_buffer: *mut u8,
    uncompressed_buffer_size: u32,
    compressed_buffer: *const u8,
    compressed_buffer_size: u32,
    uncompressed_chunk_size: u32,
    final_uncompressed_size: *mut u32,
    _work_space: *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `compressed_buffer` is readable for `compressed_buffer_size` bytes.
    let Some(src) =
        (unsafe { ForeignSlice::from_raw(compressed_buffer, compressed_buffer_size as usize) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `uncompressed_buffer` is writable for `uncompressed_buffer_size` bytes.
    let Some(mut dst) = (unsafe {
        ForeignSliceMut::from_raw(uncompressed_buffer, uncompressed_buffer_size as usize)
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    match finish_decompress(compress::decompress_buffer_io(
        compression_format,
        &src,
        &mut dst,
        uncompressed_chunk_size,
    )) {
        Ok(written) => {
            if !final_uncompressed_size.is_null() {
                // SAFETY: caller guarantees non-null `final_uncompressed_size` is writable.
                unsafe { final_uncompressed_size.write_unaligned(written) };
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `RtlDecompressBufferEx`: decompress using default chunk size.
///
/// # Safety
/// Same as [`RtlDecompressBufferEx2`].
pub(crate) unsafe extern "system" fn RtlDecompressBufferEx(
    compression_format: u16,
    uncompressed_buffer: *mut u8,
    uncompressed_buffer_size: u32,
    compressed_buffer: *const u8,
    compressed_buffer_size: u32,
    final_uncompressed_size: *mut u32,
    _work_space: *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `compressed_buffer` is readable for `compressed_buffer_size` bytes.
    let Some(src) =
        (unsafe { ForeignSlice::from_raw(compressed_buffer, compressed_buffer_size as usize) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `uncompressed_buffer` is writable for `uncompressed_buffer_size` bytes.
    let Some(mut dst) = (unsafe {
        ForeignSliceMut::from_raw(uncompressed_buffer, uncompressed_buffer_size as usize)
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    match finish_decompress(compress::decompress_buffer_io(
        compression_format,
        &src,
        &mut dst,
        DEFAULT_CHUNK_SIZE_U32,
    )) {
        Ok(written) => {
            if !final_uncompressed_size.is_null() {
                // SAFETY: caller guarantees non-null `final_uncompressed_size` is writable.
                unsafe { final_uncompressed_size.write_unaligned(written) };
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `RtlDecompressBuffer`: decompress without workspace argument.
///
/// # Safety
/// Same as [`RtlDecompressBufferEx2`].
pub(crate) unsafe extern "system" fn RtlDecompressBuffer(
    compression_format: u16,
    uncompressed_buffer: *mut u8,
    uncompressed_buffer_size: u32,
    compressed_buffer: *const u8,
    compressed_buffer_size: u32,
    final_uncompressed_size: *mut u32,
) -> NTSTATUS {
    // SAFETY: caller guarantees `compressed_buffer` is readable for `compressed_buffer_size` bytes.
    let Some(src) =
        (unsafe { ForeignSlice::from_raw(compressed_buffer, compressed_buffer_size as usize) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `uncompressed_buffer` is writable for `uncompressed_buffer_size` bytes.
    let Some(mut dst) = (unsafe {
        ForeignSliceMut::from_raw(uncompressed_buffer, uncompressed_buffer_size as usize)
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    match finish_decompress(compress::decompress_buffer_io(
        compression_format,
        &src,
        &mut dst,
        DEFAULT_CHUNK_SIZE_U32,
    )) {
        Ok(written) => {
            if !final_uncompressed_size.is_null() {
                // SAFETY: caller guarantees non-null `final_uncompressed_size` is writable.
                unsafe { final_uncompressed_size.write_unaligned(written) };
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `RtlDecompressFragmentEx`: decompress a sub-range starting at
/// `fragment_offset` with an explicit chunk size.
///
/// # Safety
/// Buffer pointers must be valid for their lengths and `final_uncompressed_size`
/// must be writable when non-null.
pub(crate) unsafe extern "system" fn RtlDecompressFragmentEx(
    compression_format: u16,
    uncompressed_fragment: *mut u8,
    uncompressed_fragment_size: u32,
    compressed_buffer: *const u8,
    compressed_buffer_size: u32,
    fragment_offset: u32,
    uncompressed_chunk_size: u32,
    final_uncompressed_size: *mut u32,
    _work_space: *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `compressed_buffer` is readable for `compressed_buffer_size` bytes.
    let Some(src) =
        (unsafe { ForeignSlice::from_raw(compressed_buffer, compressed_buffer_size as usize) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `uncompressed_fragment` is writable for `uncompressed_fragment_size` bytes.
    let Some(mut dst) = (unsafe {
        ForeignSliceMut::from_raw(uncompressed_fragment, uncompressed_fragment_size as usize)
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    match finish_decompress(compress::decompress_fragment_io(
        compression_format,
        &src,
        &mut dst,
        fragment_offset,
        uncompressed_chunk_size,
    )) {
        Ok(written) => {
            if !final_uncompressed_size.is_null() {
                // SAFETY: caller guarantees non-null `final_uncompressed_size` is writable.
                unsafe { final_uncompressed_size.write_unaligned(written) };
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `RtlDecompressFragment`: decompress a sub-range using default chunk size.
///
/// # Safety
/// Same as [`RtlDecompressFragmentEx`].
pub(crate) unsafe extern "system" fn RtlDecompressFragment(
    compression_format: u16,
    uncompressed_fragment: *mut u8,
    uncompressed_fragment_size: u32,
    compressed_buffer: *const u8,
    compressed_buffer_size: u32,
    fragment_offset: u32,
    final_uncompressed_size: *mut u32,
    _work_space: *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `compressed_buffer` is readable for `compressed_buffer_size` bytes.
    let Some(src) =
        (unsafe { ForeignSlice::from_raw(compressed_buffer, compressed_buffer_size as usize) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `uncompressed_fragment` is writable for `uncompressed_fragment_size` bytes.
    let Some(mut dst) = (unsafe {
        ForeignSliceMut::from_raw(uncompressed_fragment, uncompressed_fragment_size as usize)
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    match finish_decompress(compress::decompress_fragment_io(
        compression_format,
        &src,
        &mut dst,
        fragment_offset,
        DEFAULT_CHUNK_SIZE_U32,
    )) {
        Ok(written) => {
            if !final_uncompressed_size.is_null() {
                // SAFETY: caller guarantees non-null `final_uncompressed_size` is writable.
                unsafe { final_uncompressed_size.write_unaligned(written) };
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}
