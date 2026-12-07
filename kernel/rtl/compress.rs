//! Kernel wrappers for NT runtime compression and decompression (`Rtl*Compress*`,
//! `Rtl*Decompress*`), delegating to the pure `lib/rtl/compress.rs` engine.

#![allow(non_snake_case)]

use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::status::{
    NTSTATUS, STATUS_BAD_COMPRESSION_BUFFER, STATUS_BUFFER_ALL_ZEROS, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
    STATUS_UNSUPPORTED_COMPRESSION,
};
use nk_rtl::compress::{self, CompressError};

/// Copy `len` bytes from a foreign (driver or user-mapped) buffer into a
/// kernel-owned `Vec<u8>` so pure `nk_rtl::compress` code never forms `&[u8]`
/// over memory that may alias `dst` or be mutated concurrently.
///
/// # Safety
/// `ptr` must be valid for reading `len` bytes when `len > 0`.
unsafe fn copy_foreign_in(ptr: *const u8, len: usize) -> Result<Vec<u8>, NTSTATUS> {
    let mut buf = Vec::new();
    if len == 0 {
        return Ok(buf);
    }
    buf.try_reserve_exact(len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    // SAFETY: `buf` has capacity >= `len`; `ptr` is valid per caller contract
    // and disjoint from the freshly allocated `Vec` buffer.
    unsafe {
        core::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), len);
        buf.set_len(len);
    }
    Ok(buf)
}

/// Allocate a zeroed kernel-owned staging buffer for compression output.
fn alloc_staging(len: usize) -> Result<Vec<u8>, NTSTATUS> {
    let mut buf = Vec::new();
    if len == 0 {
        return Ok(buf);
    }
    buf.try_reserve_exact(len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    buf.resize(len, 0);
    Ok(buf)
}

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
    if (uncompressed_buffer_size > 0 && uncompressed_buffer.is_null())
        || (compressed_buffer_size > 0 && compressed_buffer.is_null())
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller supplied valid input buffer per NT ABI.
    let src =
        match unsafe { copy_foreign_in(uncompressed_buffer, uncompressed_buffer_size as usize) } {
            Ok(b) => b,
            Err(st) => return st,
        };
    let mut dst = match alloc_staging(compressed_buffer_size as usize) {
        Ok(b) => b,
        Err(st) => return st,
    };
    match compress::compress_buffer(
        compression_format_and_engine,
        &src,
        &mut dst,
        uncompressed_chunk_size,
    ) {
        Ok(outcome) => {
            if outcome.written > 0 {
                // SAFETY: caller supplied writable `compressed_buffer` of at least
                // `compressed_buffer_size >= outcome.written` bytes; `dst` is disjoint.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        dst.as_ptr(),
                        compressed_buffer,
                        outcome.written,
                    );
                }
            }
            if !final_compressed_size.is_null() {
                // SAFETY: caller-provided writable pointer.
                unsafe { final_compressed_size.write(outcome.written as u32) };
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
    if (uncompressed_buffer_size > 0 && uncompressed_buffer.is_null())
        || (compressed_buffer_size > 0 && compressed_buffer.is_null())
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller supplied valid compressed buffer per NT ABI.
    let src = match unsafe { copy_foreign_in(compressed_buffer, compressed_buffer_size as usize) } {
        Ok(b) => b,
        Err(st) => return st,
    };
    let mut dst = match alloc_staging(uncompressed_buffer_size as usize) {
        Ok(b) => b,
        Err(st) => return st,
    };
    match compress::decompress_buffer(compression_format, &src, &mut dst, uncompressed_chunk_size) {
        Ok(written) => {
            if written > 0 {
                // SAFETY: caller supplied writable `uncompressed_buffer` of at least
                // `uncompressed_buffer_size >= written` bytes; `dst` is disjoint.
                unsafe {
                    core::ptr::copy_nonoverlapping(dst.as_ptr(), uncompressed_buffer, written);
                }
            }
            if !final_uncompressed_size.is_null() {
                // SAFETY: caller-provided writable pointer.
                unsafe { final_uncompressed_size.write(written as u32) };
            }
            STATUS_SUCCESS
        }
        Err(e) => map_err(e),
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
    work_space: *mut c_void,
) -> NTSTATUS {
    // SAFETY: delegates with the same caller pointers.
    unsafe {
        RtlDecompressBufferEx2(
            compression_format,
            uncompressed_buffer,
            uncompressed_buffer_size,
            compressed_buffer,
            compressed_buffer_size,
            compress::DEFAULT_CHUNK_SIZE as u32,
            final_uncompressed_size,
            work_space,
        )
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
    // SAFETY: delegates with the same caller pointers.
    unsafe {
        RtlDecompressBufferEx2(
            compression_format,
            uncompressed_buffer,
            uncompressed_buffer_size,
            compressed_buffer,
            compressed_buffer_size,
            compress::DEFAULT_CHUNK_SIZE as u32,
            final_uncompressed_size,
            core::ptr::null_mut(),
        )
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
    if (uncompressed_fragment_size > 0 && uncompressed_fragment.is_null())
        || (compressed_buffer_size > 0 && compressed_buffer.is_null())
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller supplied valid compressed buffer per NT ABI.
    let src = match unsafe { copy_foreign_in(compressed_buffer, compressed_buffer_size as usize) } {
        Ok(b) => b,
        Err(st) => return st,
    };
    let mut dst = match alloc_staging(uncompressed_fragment_size as usize) {
        Ok(b) => b,
        Err(st) => return st,
    };
    match compress::decompress_fragment(
        compression_format,
        &src,
        &mut dst,
        fragment_offset,
        uncompressed_chunk_size,
    ) {
        Ok(written) => {
            if written > 0 {
                // SAFETY: caller supplied writable `uncompressed_fragment` of at least
                // `uncompressed_fragment_size >= written` bytes; `dst` is disjoint.
                unsafe {
                    core::ptr::copy_nonoverlapping(dst.as_ptr(), uncompressed_fragment, written);
                }
            }
            if !final_uncompressed_size.is_null() {
                // SAFETY: caller-provided writable pointer.
                unsafe { final_uncompressed_size.write(written as u32) };
            }
            STATUS_SUCCESS
        }
        Err(e) => map_err(e),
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
    work_space: *mut c_void,
) -> NTSTATUS {
    // SAFETY: delegates with the same caller pointers.
    unsafe {
        RtlDecompressFragmentEx(
            compression_format,
            uncompressed_fragment,
            uncompressed_fragment_size,
            compressed_buffer,
            compressed_buffer_size,
            fragment_offset,
            compress::DEFAULT_CHUNK_SIZE as u32,
            final_uncompressed_size,
            work_space,
        )
    }
}
