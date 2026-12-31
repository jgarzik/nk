//! NT runtime compression and decompression: LZNT1, XPRESS (plain LZ77),
//! and XPRESS Huffman (MS-XCA).
//!
//! Pure, `no_std`, host-testable implementations behind the kernel's
//! `RtlGetCompressionWorkSpaceSize`, `RtlCompressBuffer`,
//! `RtlDecompressBuffer{,Ex,Ex2}`, and `RtlDecompressFragment{,Ex}` exports.

use alloc::vec::Vec;
use nk_pod::{ByteSink, ByteSource};

/// No compression.
#[cfg(test)]
pub const COMPRESSION_FORMAT_NONE: u16 = 0x0000;

/// Default compression (invalid as a direct format argument).
#[cfg(test)]
pub const COMPRESSION_FORMAT_DEFAULT: u16 = 0x0001;

/// LZNT1 chunked compression (NTFS compressed attributes).
pub const COMPRESSION_FORMAT_LZNT1: u16 = 0x0002;
/// Plain LZ77 XPRESS (MS-XCA section 2.3/2.4).
pub const COMPRESSION_FORMAT_XPRESS: u16 = 0x0003;
/// LZ77 + canonical Huffman XPRESS (MS-XCA section 2.1/2.2).
pub const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 0x0004;

/// Format mask (low byte of `CompressionFormatAndEngine`).
pub const COMPRESSION_FORMAT_MASK: u16 = 0x00FF;
/// Engine mask (high byte of `CompressionFormatAndEngine`).
pub const COMPRESSION_ENGINE_MASK: u16 = 0xFF00;

/// Standard compression engine.
pub const COMPRESSION_ENGINE_STANDARD: u16 = 0x0000;
/// Maximum compression engine.
pub const COMPRESSION_ENGINE_MAXIMUM: u16 = 0x0100;
/// Hibernation compression engine.
pub const COMPRESSION_ENGINE_HIBER: u16 = 0x0200;

/// Default LZNT1 chunk size (4 KiB).
pub const DEFAULT_CHUNK_SIZE: usize = 4096;

/// Errors returned by compression and decompression routines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressError {
    /// Format < 2 (`NONE` / `DEFAULT`) or invalid argument.
    InvalidParameter,
    /// Format > 4.
    UnsupportedCompression,
    /// Unsupported engine for the requested format.
    NotSupported,
    /// Output buffer too small to hold compressed data.
    BufferTooSmall,
    /// Compressed input is corrupt, truncated, or expands past the output buffer.
    BadBuffer,
    /// Allocation failed or requested decompression buffer exceeds the safety cap.
    InsufficientResources,
}

/// Successful compression outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressOutcome {
    /// Number of compressed bytes written to the output buffer.
    pub written: usize,
    /// True when LZNT1 detected an all-zero non-empty input buffer
    /// (`STATUS_BUFFER_ALL_ZEROS`).
    pub all_zeros: bool,
}

/// Validate `format_and_engine` and return `(buffer_ws, fragment_ws)` sizes.
pub fn workspace_size(format_and_engine: u16) -> Result<(u32, u32), CompressError> {
    let format = format_and_engine & COMPRESSION_FORMAT_MASK;
    let engine = format_and_engine & COMPRESSION_ENGINE_MASK;
    if format < COMPRESSION_FORMAT_LZNT1 {
        return Err(CompressError::InvalidParameter);
    }
    if format > COMPRESSION_FORMAT_XPRESS_HUFF {
        return Err(CompressError::UnsupportedCompression);
    }
    match (format, engine) {
        (COMPRESSION_FORMAT_LZNT1, COMPRESSION_ENGINE_STANDARD) => Ok((0x1_0020, 0x1000)),
        (COMPRESSION_FORMAT_LZNT1, COMPRESSION_ENGINE_MAXIMUM) => Ok((0x1_0020, 0x1000)),
        (COMPRESSION_FORMAT_XPRESS, COMPRESSION_ENGINE_STANDARD) => Ok((0xEF27, 0x0000)),
        (COMPRESSION_FORMAT_XPRESS, COMPRESSION_ENGINE_MAXIMUM) => Ok((0x1_0000, 0x0000)),
        (COMPRESSION_FORMAT_XPRESS, COMPRESSION_ENGINE_HIBER) => Ok((0xEF27, 0x0000)),
        (COMPRESSION_FORMAT_XPRESS_HUFF, COMPRESSION_ENGINE_STANDARD) => Ok((0x2_8A5F, 0x1429)),
        (COMPRESSION_FORMAT_XPRESS_HUFF, COMPRESSION_ENGINE_MAXIMUM) => Ok((0x2_8A5F, 0x1429)),
        (COMPRESSION_FORMAT_XPRESS_HUFF, COMPRESSION_ENGINE_HIBER) => Ok((0x2_8A5F, 0x1429)),
        _ => Err(CompressError::NotSupported),
    }
}

/// Compress `src` into `dst` using `format_and_engine` and `chunk_size`.
#[cfg(test)]
pub fn compress_buffer(
    format_and_engine: u16,
    src: &[u8],
    dst: &mut [u8],
    chunk_size: u32,
) -> Result<CompressOutcome, CompressError> {
    compress_buffer_io(format_and_engine, src, dst, chunk_size)
}

/// Compress `src` into `dst` directly over index-based [`ByteSource`] /
/// [`ByteSink`] views (zero staging copies for foreign kernel buffers).
pub fn compress_buffer_io<S, D>(
    format_and_engine: u16,
    src: &S,
    dst: &mut D,
    chunk_size: u32,
) -> Result<CompressOutcome, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSource + ByteSink + ?Sized,
{
    let format = format_and_engine & COMPRESSION_FORMAT_MASK;
    let engine = format_and_engine & COMPRESSION_ENGINE_MASK;
    if format < COMPRESSION_FORMAT_LZNT1 {
        return Err(CompressError::InvalidParameter);
    }
    if format > COMPRESSION_FORMAT_XPRESS_HUFF {
        return Err(CompressError::UnsupportedCompression);
    }
    match engine {
        COMPRESSION_ENGINE_STANDARD | COMPRESSION_ENGINE_MAXIMUM | COMPRESSION_ENGINE_HIBER => {}
        _ => return Err(CompressError::NotSupported),
    }
    match format {
        COMPRESSION_FORMAT_LZNT1 => lznt1_compress(src, dst, normalize_lznt1_chunk(chunk_size)),
        COMPRESSION_FORMAT_XPRESS => {
            let written = xpress_lz_compress(src, dst)?;
            Ok(CompressOutcome {
                written,
                all_zeros: false,
            })
        }
        COMPRESSION_FORMAT_XPRESS_HUFF => {
            let written = xpress_huff_compress(src, dst)?;
            Ok(CompressOutcome {
                written,
                all_zeros: false,
            })
        }
        _ => Err(CompressError::UnsupportedCompression),
    }
}

/// Decompress `src` into `dst` using `format` and `chunk_size`.
#[cfg(test)]
pub fn decompress_buffer(
    format: u16,
    src: &[u8],
    dst: &mut [u8],
    chunk_size: u32,
) -> Result<usize, CompressError> {
    decompress_buffer_io(format, src, dst, chunk_size)
}

/// Decompress `src` into `dst` directly over index-based [`ByteSource`] /
/// [`ByteSink`] views with zero heap allocation (matching Windows paging-read
/// semantics).
pub fn decompress_buffer_io<S, D>(
    format: u16,
    src: &S,
    dst: &mut D,
    chunk_size: u32,
) -> Result<usize, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSource + ByteSink + ?Sized,
{
    let fmt = format & COMPRESSION_FORMAT_MASK;
    if fmt < COMPRESSION_FORMAT_LZNT1 {
        return Err(CompressError::InvalidParameter);
    }
    if fmt > COMPRESSION_FORMAT_XPRESS_HUFF {
        return Err(CompressError::UnsupportedCompression);
    }
    match fmt {
        COMPRESSION_FORMAT_LZNT1 => lznt1_decompress(src, dst, normalize_lznt1_chunk(chunk_size)),
        COMPRESSION_FORMAT_XPRESS => xpress_lz_decompress(src, dst),
        COMPRESSION_FORMAT_XPRESS_HUFF => xpress_huff_decompress(src, dst),
        _ => Err(CompressError::UnsupportedCompression),
    }
}

/// Decompress a slice starting at `fragment_offset` of the logical uncompressed
/// stream into `dst`.
#[cfg(test)]
pub fn decompress_fragment(
    format: u16,
    src: &[u8],
    dst: &mut [u8],
    fragment_offset: u32,
    chunk_size: u32,
) -> Result<usize, CompressError> {
    decompress_fragment_io(format, src, dst, fragment_offset, chunk_size)
}

/// Decompress a sub-range starting at `fragment_offset` directly over
/// index-based [`ByteSource`] / [`ByteSink`] views.
pub fn decompress_fragment_io<S, D>(
    format: u16,
    src: &S,
    dst: &mut D,
    fragment_offset: u32,
    chunk_size: u32,
) -> Result<usize, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSource + ByteSink + ?Sized,
{
    let fmt = format & COMPRESSION_FORMAT_MASK;
    if fmt < COMPRESSION_FORMAT_LZNT1 {
        return Err(CompressError::InvalidParameter);
    }
    if fmt > COMPRESSION_FORMAT_XPRESS_HUFF {
        return Err(CompressError::UnsupportedCompression);
    }
    let frag_off = fragment_offset as usize;
    match fmt {
        COMPRESSION_FORMAT_LZNT1 => {
            lznt1_decompress_fragment(src, dst, frag_off, normalize_lznt1_chunk(chunk_size))
        }
        COMPRESSION_FORMAT_XPRESS | COMPRESSION_FORMAT_XPRESS_HUFF => {
            if frag_off == 0 {
                return match fmt {
                    COMPRESSION_FORMAT_XPRESS => xpress_lz_decompress_inner(src, dst, true),
                    COMPRESSION_FORMAT_XPRESS_HUFF => xpress_huff_decompress_inner(src, dst, true),
                    _ => unreachable!(),
                };
            }
            const MAX_FRAGMENT_DECOMPRESS: usize = 64 * 1024 * 1024;
            let need = frag_off
                .checked_add(dst.cap())
                .ok_or(CompressError::InvalidParameter)?;
            if need > MAX_FRAGMENT_DECOMPRESS {
                return Err(CompressError::InsufficientResources);
            }
            let mut full = Vec::new();
            full.try_reserve_exact(need)
                .map_err(|_| CompressError::InsufficientResources)?;
            full.resize(need, 0);
            let produced = match fmt {
                COMPRESSION_FORMAT_XPRESS => {
                    xpress_lz_decompress_inner(src, full.as_mut_slice(), true)?
                }
                COMPRESSION_FORMAT_XPRESS_HUFF => {
                    xpress_huff_decompress_inner(src, full.as_mut_slice(), true)?
                }
                _ => unreachable!(),
            };
            if frag_off >= produced {
                return Ok(0);
            }
            let copy = (produced - frag_off).min(dst.cap());
            if !dst.put_at(0, &full[frag_off..frag_off + copy]) {
                return Err(CompressError::BadBuffer);
            }
            Ok(copy)
        }
        _ => Err(CompressError::UnsupportedCompression),
    }
}

fn normalize_lznt1_chunk(chunk_size: u32) -> usize {
    match chunk_size {
        512 | 1024 | 2048 | 4096 => chunk_size as usize,
        _ => DEFAULT_CHUNK_SIZE,
    }
}

// ---------------------------------------------------------------------------
// LZNT1 (MS-XCA section 2.5)
// ---------------------------------------------------------------------------

/// Return `(disp_bits, len_bits)` for an LZNT1 copy token at `out_pos >= 1`.
#[inline]
fn lznt1_split(out_pos: usize) -> (u32, u32) {
    debug_assert!(out_pos >= 1);
    let mut disp_bits = 4u32;
    let mut v = out_pos - 1;
    while v >= 16 {
        v >>= 1;
        disp_bits += 1;
    }
    (disp_bits, 16 - disp_bits)
}

fn lznt1_compress_chunk(chunk: &[u8], out: &mut [u8]) -> Option<usize> {
    let n = chunk.len();
    if n == 0 {
        return Some(0);
    }
    // 1024-entry 3-byte hash table (2 KiB on stack).
    let mut head = [u16::MAX; 1024];
    let mut pos = 0usize;
    let mut out_pos = 0usize;

    while pos < n {
        if out_pos >= out.len() {
            return None;
        }
        let flag_idx = out_pos;
        out[flag_idx] = 0;
        out_pos += 1;
        let mut flags = 0u8;

        for bit in 0..8u8 {
            if pos >= n {
                break;
            }
            let mut best_len = 0usize;
            let mut best_off = 0usize;

            if pos > 0 && pos + 3 <= n {
                let (disp_bits, len_bits) = lznt1_split(pos);
                let max_off = (1usize << disp_bits).min(pos);
                let max_len = ((1usize << len_bits) + 2).min(n - pos);

                // Quick hash lookup + immediate run-length check (offset 1).
                let h = hash3(chunk[pos], chunk[pos + 1], chunk[pos + 2]) & 1023;
                let prev = head[h];
                head[h] = pos as u16;

                let candidates = [
                    (prev != u16::MAX).then_some(prev as usize),
                    Some(pos - 1),
                    pos.checked_sub(2),
                    pos.checked_sub(4),
                ];
                for cand in candidates.into_iter().flatten() {
                    let off = pos - cand;
                    if off == 0 || off > max_off {
                        continue;
                    }
                    let mut mlen = 0usize;
                    while mlen < max_len && chunk[cand + mlen] == chunk[pos + mlen] {
                        mlen += 1;
                    }
                    if mlen >= 3 && mlen > best_len {
                        best_len = mlen;
                        best_off = off;
                        if best_len == max_len {
                            break;
                        }
                    }
                }
            } else if pos + 3 <= n {
                let h = hash3(chunk[pos], chunk[pos + 1], chunk[pos + 2]) & 1023;
                head[h] = pos as u16;
            }

            if best_len >= 3 {
                if out_pos + 2 > out.len() {
                    return None;
                }
                let (_, len_bits) = lznt1_split(pos);
                let token: u16 = (((best_off - 1) as u16) << len_bits) | ((best_len - 3) as u16);
                out[out_pos..out_pos + 2].copy_from_slice(&token.to_le_bytes());
                out_pos += 2;
                flags |= 1u8 << bit;
                // Update hash entries across matched span (capped to keep O(N)).
                let step_end = (pos + best_len).min(n.saturating_sub(2));
                let limit = (pos + 8).min(step_end);
                for p in (pos + 1)..limit {
                    let h = hash3(chunk[p], chunk[p + 1], chunk[p + 2]) & 1023;
                    head[h] = p as u16;
                }
                pos += best_len;
            } else {
                if out_pos >= out.len() {
                    return None;
                }
                out[out_pos] = chunk[pos];
                out_pos += 1;
                pos += 1;
            }
        }
        out[flag_idx] = flags;
    }

    Some(out_pos)
}

fn lznt1_compress<S, D>(
    src: &S,
    dst: &mut D,
    chunk_size: usize,
) -> Result<CompressOutcome, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSink + ?Sized,
{
    let src_len = src.len();
    if src_len == 0 {
        return Ok(CompressOutcome {
            written: 0,
            all_zeros: false,
        });
    }
    let mut all_zeros = true;
    let mut dst_pos = 0usize;
    let mut in_pos = 0usize;
    let mut chunk_buf = [0u8; DEFAULT_CHUNK_SIZE];
    let mut tmp = [0u8; DEFAULT_CHUNK_SIZE];

    while in_pos < src_len {
        let take = (src_len - in_pos).min(chunk_size);
        let chunk = &mut chunk_buf[..take];
        if !src.copy_at(in_pos, chunk) {
            return Err(CompressError::BadBuffer);
        }
        in_pos += take;
        if all_zeros && chunk.iter().any(|&b| b != 0) {
            all_zeros = false;
        }
        let compressed = lznt1_compress_chunk(chunk, &mut tmp[..take.saturating_sub(1)]);
        if let Some(clen) = compressed
            && clen > 0
            && clen < take
        {
            if dst_pos + 2 + clen > dst.cap() {
                return Err(CompressError::BufferTooSmall);
            }
            let header: u16 = 0xB000 | ((clen - 1) as u16);
            if !dst.put_u16_le(dst_pos, header) || !dst.put_at(dst_pos + 2, &tmp[..clen]) {
                return Err(CompressError::BufferTooSmall);
            }
            dst_pos += 2 + clen;
        } else {
            // Uncompressed chunk.
            if dst_pos + 2 + take > dst.cap() {
                return Err(CompressError::BufferTooSmall);
            }
            let header: u16 = 0x3000 | ((take - 1) as u16);
            if !dst.put_u16_le(dst_pos, header) || !dst.put_at(dst_pos + 2, chunk) {
                return Err(CompressError::BufferTooSmall);
            }
            dst_pos += 2 + take;
        }
    }

    // Trailing 0x0000 terminator when space permits (not counted in written size,
    // matching Windows RtlCompressBuffer for NTFS cluster-padded compression units).
    if dst_pos + 2 <= dst.cap() {
        let _ = dst.put_u16_le(dst_pos, 0);
    }

    Ok(CompressOutcome {
        written: dst_pos,
        all_zeros,
    })
}

fn lznt1_decompress_chunk(
    payload: &[u8],
    is_compressed: bool,
    out: &mut [u8],
    max_chunk: usize,
) -> Result<usize, CompressError> {
    if !is_compressed {
        if payload.len() > out.len() || payload.len() > max_chunk {
            return Err(CompressError::BadBuffer);
        }
        out[..payload.len()].copy_from_slice(payload);
        return Ok(payload.len());
    }

    let limit = out.len().min(max_chunk);
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;

    while in_pos < payload.len() {
        let flags = payload[in_pos];
        in_pos += 1;
        for bit in 0..8u8 {
            if in_pos >= payload.len() {
                break;
            }
            if (flags & (1u8 << bit)) == 0 {
                if out_pos >= limit {
                    return Err(CompressError::BadBuffer);
                }
                out[out_pos] = payload[in_pos];
                in_pos += 1;
                out_pos += 1;
            } else {
                if in_pos + 2 > payload.len() || out_pos == 0 {
                    return Err(CompressError::BadBuffer);
                }
                let token = u16::from_le_bytes([payload[in_pos], payload[in_pos + 1]]);
                in_pos += 2;
                let (_, len_bits) = lznt1_split(out_pos);
                let len_mask = (1u16 << len_bits) - 1;
                let length = ((token & len_mask) as usize) + 3;
                let offset = ((token >> len_bits) as usize) + 1;
                if offset > out_pos || out_pos + length > limit {
                    return Err(CompressError::BadBuffer);
                }
                for _ in 0..length {
                    out[out_pos] = out[out_pos - offset];
                    out_pos += 1;
                }
            }
        }
    }
    Ok(out_pos)
}

fn lznt1_decompress<S, D>(src: &S, dst: &mut D, chunk_size: usize) -> Result<usize, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSink + ?Sized,
{
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let src_len = src.len();
    let dst_cap = dst.cap();
    let mut payload_buf = [0u8; DEFAULT_CHUNK_SIZE];
    let mut out_buf = [0u8; DEFAULT_CHUNK_SIZE];

    while in_pos + 2 <= src_len {
        let header = src.get_u16_le(in_pos).ok_or(CompressError::BadBuffer)?;
        in_pos += 2;
        if header == 0 {
            break;
        }
        let sig = (header >> 12) & 0x7;
        if sig != 0x3 {
            return Err(CompressError::BadBuffer);
        }
        let is_compressed = (header & 0x8000) != 0;
        let payload_len = ((header & 0x0FFF) as usize) + 1;
        if in_pos + payload_len > src_len {
            return Err(CompressError::BadBuffer);
        }
        let payload = &mut payload_buf[..payload_len];
        if !src.copy_at(in_pos, payload) {
            return Err(CompressError::BadBuffer);
        }
        in_pos += payload_len;

        let room = (dst_cap - out_pos).min(chunk_size);
        let produced =
            lznt1_decompress_chunk(payload, is_compressed, &mut out_buf[..room], chunk_size)?;
        if !dst.put_at(out_pos, &out_buf[..produced]) {
            return Err(CompressError::BadBuffer);
        }
        out_pos += produced;
    }

    Ok(out_pos)
}

fn lznt1_decompress_fragment<S, D>(
    src: &S,
    dst: &mut D,
    frag_off: usize,
    chunk_size: usize,
) -> Result<usize, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSink + ?Sized,
{
    let mut in_pos = 0usize;
    let mut logical_pos = 0usize;
    let mut written = 0usize;
    let src_len = src.len();
    let dst_cap = dst.cap();
    let mut payload_buf = [0u8; DEFAULT_CHUNK_SIZE];
    let mut scratch = [0u8; DEFAULT_CHUNK_SIZE];

    while in_pos + 2 <= src_len && written < dst_cap {
        let header = src.get_u16_le(in_pos).ok_or(CompressError::BadBuffer)?;
        in_pos += 2;
        if header == 0 {
            break;
        }
        let sig = (header >> 12) & 0x7;
        if sig != 0x3 {
            return Err(CompressError::BadBuffer);
        }
        let is_compressed = (header & 0x8000) != 0;
        let payload_len = ((header & 0x0FFF) as usize) + 1;
        if in_pos + payload_len > src_len {
            return Err(CompressError::BadBuffer);
        }
        let payload = &mut payload_buf[..payload_len];
        if !src.copy_at(in_pos, payload) {
            return Err(CompressError::BadBuffer);
        }
        in_pos += payload_len;

        let produced = lznt1_decompress_chunk(
            payload,
            is_compressed,
            &mut scratch[..chunk_size],
            chunk_size,
        )?;
        let chunk_end = logical_pos + produced;
        if chunk_end > frag_off {
            let start_in_chunk = frag_off.saturating_sub(logical_pos);
            let avail = produced - start_in_chunk;
            let take = avail.min(dst_cap - written);
            if !dst.put_at(written, &scratch[start_in_chunk..start_in_chunk + take]) {
                return Err(CompressError::BadBuffer);
            }
            written += take;
        }
        logical_pos = chunk_end;
    }

    Ok(written)
}

// ---------------------------------------------------------------------------
// XPRESS Plain LZ77 (MS-XCA section 2.3 / 2.4)
// ---------------------------------------------------------------------------

fn xpress_lz_compress<S, D>(src: &S, dst: &mut D) -> Result<usize, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSource + ByteSink + ?Sized,
{
    let n = src.len();
    if n == 0 {
        return Ok(0);
    }
    let dst_cap = dst.cap();
    let mut head = [u32::MAX; 4096];
    let mut pos = 0usize;
    let mut out_pos = 0usize;

    let mut indicator_pos = 0usize;
    let mut indicator = 0u32;
    let mut indicator_bits = 0u32;
    let mut nibble_pos: Option<usize> = None;

    macro_rules! ensure_indicator {
        () => {
            if indicator_bits == 0 {
                if out_pos + 4 > dst_cap {
                    return Err(CompressError::BufferTooSmall);
                }
                indicator_pos = out_pos;
                if !dst.put_u32_le(out_pos, 0) {
                    return Err(CompressError::BufferTooSmall);
                }
                out_pos += 4;
                indicator = 0;
                indicator_bits = 32;
            }
        };
    }

    macro_rules! push_bit {
        ($bit:expr) => {
            indicator = (indicator << 1) | ($bit & 1);
            indicator_bits -= 1;
            if indicator_bits == 0 && !dst.put_u32_le(indicator_pos, indicator) {
                return Err(CompressError::BufferTooSmall);
            }
        };
    }

    while pos < n {
        ensure_indicator!();

        let mut best_len = 0usize;
        let mut best_off = 0usize;
        if pos > 0 && pos + 3 <= n {
            let b0 = src.get_u8(pos).ok_or(CompressError::BadBuffer)?;
            let b1 = src.get_u8(pos + 1).ok_or(CompressError::BadBuffer)?;
            let b2 = src.get_u8(pos + 2).ok_or(CompressError::BadBuffer)?;
            let h = hash3(b0, b1, b2) & 4095;
            let prev = head[h];
            head[h] = pos as u32;
            let max_off = pos.min(8192);
            let max_len = (n - pos).min(0xFFFF);

            let candidates = [(prev != u32::MAX).then_some(prev as usize), Some(pos - 1)];
            for cand in candidates.into_iter().flatten() {
                let off = pos - cand;
                if off == 0 || off > max_off {
                    continue;
                }
                let mut mlen = 0usize;
                while mlen < max_len && src.get_u8(cand + mlen) == src.get_u8(pos + mlen) {
                    mlen += 1;
                }
                if mlen >= 3 && mlen > best_len {
                    best_len = mlen;
                    best_off = off;
                }
            }
        } else if pos + 3 <= n {
            let b0 = src.get_u8(pos).ok_or(CompressError::BadBuffer)?;
            let b1 = src.get_u8(pos + 1).ok_or(CompressError::BadBuffer)?;
            let b2 = src.get_u8(pos + 2).ok_or(CompressError::BadBuffer)?;
            let h = hash3(b0, b1, b2) & 4095;
            head[h] = pos as u32;
        }

        if best_len >= 3 {
            push_bit!(1);
            let len_minus_3 = best_len - 3;
            let low_len = len_minus_3.min(7) as u16;
            let tok: u16 = (((best_off - 1) as u16) << 3) | low_len;
            if out_pos + 2 > dst_cap {
                return Err(CompressError::BufferTooSmall);
            }
            if !dst.put_u16_le(out_pos, tok) {
                return Err(CompressError::BufferTooSmall);
            }
            out_pos += 2;

            if len_minus_3 >= 7 {
                let rem = len_minus_3 - 7;
                let nib = rem.min(15) as u8;
                if let Some(np) = nibble_pos.take() {
                    let prev = dst.get_u8(np).ok_or(CompressError::BufferTooSmall)?;
                    if !dst.put_u8(np, prev | (nib << 4)) {
                        return Err(CompressError::BufferTooSmall);
                    }
                } else {
                    if out_pos >= dst_cap {
                        return Err(CompressError::BufferTooSmall);
                    }
                    if !dst.put_u8(out_pos, nib) {
                        return Err(CompressError::BufferTooSmall);
                    }
                    nibble_pos = Some(out_pos);
                    out_pos += 1;
                }
                if rem >= 15 {
                    let rem2 = rem - 15;
                    if rem2 < 255 {
                        if out_pos >= dst_cap {
                            return Err(CompressError::BufferTooSmall);
                        }
                        if !dst.put_u8(out_pos, rem2 as u8) {
                            return Err(CompressError::BufferTooSmall);
                        }
                        out_pos += 1;
                    } else if len_minus_3 <= u16::MAX as usize {
                        if out_pos + 3 > dst_cap {
                            return Err(CompressError::BufferTooSmall);
                        }
                        if !dst.put_u8(out_pos, 255)
                            || !dst.put_u16_le(out_pos + 1, len_minus_3 as u16)
                        {
                            return Err(CompressError::BufferTooSmall);
                        }
                        out_pos += 3;
                    } else {
                        if out_pos + 7 > dst_cap {
                            return Err(CompressError::BufferTooSmall);
                        }
                        if !dst.put_at(out_pos, &[255, 0, 0])
                            || !dst.put_u32_le(out_pos + 3, len_minus_3 as u32)
                        {
                            return Err(CompressError::BufferTooSmall);
                        }
                        out_pos += 7;
                    }
                }
            }
            pos += best_len;
        } else {
            push_bit!(0);
            if out_pos >= dst_cap {
                return Err(CompressError::BufferTooSmall);
            }
            let b = src.get_u8(pos).ok_or(CompressError::BadBuffer)?;
            if !dst.put_u8(out_pos, b) {
                return Err(CompressError::BufferTooSmall);
            }
            out_pos += 1;
            pos += 1;
        }
    }

    if indicator_bits > 0 {
        indicator <<= indicator_bits;
        if !dst.put_u32_le(indicator_pos, indicator) {
            return Err(CompressError::BufferTooSmall);
        }
    }

    Ok(out_pos)
}

fn xpress_lz_decompress<S, D>(src: &S, dst: &mut D) -> Result<usize, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSource + ByteSink + ?Sized,
{
    xpress_lz_decompress_inner(src, dst, false)
}

fn xpress_lz_decompress_inner<S, D>(
    src: &S,
    dst: &mut D,
    allow_prefix: bool,
) -> Result<usize, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSource + ByteSink + ?Sized,
{
    let src_len = src.len();
    let dst_cap = dst.cap();
    if src_len == 0 || (allow_prefix && dst_cap == 0) {
        return Ok(0);
    }
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let mut indicator = 0u32;
    let mut bits_left = 0u32;
    let mut saved_nibble: Option<u8> = None;

    while in_pos < src_len {
        if allow_prefix && out_pos >= dst_cap {
            break;
        }
        if bits_left == 0 {
            indicator = src.get_u32_le(in_pos).ok_or(CompressError::BadBuffer)?;
            in_pos += 4;
            bits_left = 32;
        }
        let is_match = (indicator & 0x8000_0000) != 0;
        indicator <<= 1;
        bits_left -= 1;

        if !is_match {
            let b = src.get_u8(in_pos).ok_or(CompressError::BadBuffer)?;
            if out_pos >= dst_cap {
                return if allow_prefix {
                    Ok(out_pos)
                } else {
                    Err(CompressError::BadBuffer)
                };
            }
            if !dst.put_u8(out_pos, b) {
                return Err(CompressError::BadBuffer);
            }
            in_pos += 1;
            out_pos += 1;
        } else {
            let tok = src.get_u16_le(in_pos).ok_or(CompressError::BadBuffer)?;
            in_pos += 2;
            let offset = ((tok >> 3) as usize) + 1;
            let mut length = (tok & 7) as usize;
            if length == 7 {
                let nib = if let Some(hi) = saved_nibble.take() {
                    hi
                } else {
                    let b = src.get_u8(in_pos).ok_or(CompressError::BadBuffer)?;
                    in_pos += 1;
                    saved_nibble = Some(b >> 4);
                    b & 0x0F
                };
                if nib == 15 {
                    let b = src.get_u8(in_pos).ok_or(CompressError::BadBuffer)?;
                    in_pos += 1;
                    if b == 255 {
                        let mut full =
                            usize::from(src.get_u16_le(in_pos).ok_or(CompressError::BadBuffer)?);
                        in_pos += 2;
                        if full == 0 {
                            full = src.get_u32_le(in_pos).ok_or(CompressError::BadBuffer)? as usize;
                            in_pos += 4;
                        }
                        if full < 22 {
                            return Err(CompressError::BadBuffer);
                        }
                        length = full;
                    } else {
                        length = (b as usize) + 15 + 7;
                    }
                } else {
                    length = (nib as usize) + 7;
                }
            }
            length = length.checked_add(3).ok_or(CompressError::BadBuffer)?;
            if offset > out_pos {
                return Err(CompressError::BadBuffer);
            }
            let copy = if allow_prefix {
                length.min(dst_cap - out_pos)
            } else {
                if length > dst_cap - out_pos {
                    return Err(CompressError::BadBuffer);
                }
                length
            };
            for _ in 0..copy {
                let b = dst
                    .get_u8(out_pos - offset)
                    .ok_or(CompressError::BadBuffer)?;
                if !dst.put_u8(out_pos, b) {
                    return Err(CompressError::BadBuffer);
                }
                out_pos += 1;
            }
            if allow_prefix && out_pos >= dst_cap {
                break;
            }
        }
    }

    Ok(out_pos)
}

// ---------------------------------------------------------------------------
// XPRESS Huffman (MS-XCA section 2.1 / 2.2)
// ---------------------------------------------------------------------------

const HUFF_SYMBOLS: usize = 512;
const HUFF_MAX_BITS: usize = 15;
const HUFF_CHUNK_SIZE: usize = 65536;

struct HuffBitReader<'a, S: ByteSource + ?Sized> {
    src: &'a S,
    pos: usize,
    reg: u32,
    extra: i32,
    /// Number of real unread input bits currently loaded in `reg` (never
    /// incremented past the end of `src` so truncated streams fail instead of
    /// fabricating infinite zero bits).
    available_bits: i32,
}

impl<'a, S: ByteSource + ?Sized> HuffBitReader<'a, S> {
    fn new(src: &'a S, start: usize) -> Result<Self, CompressError> {
        let w0 = u32::from(src.get_u16_le(start).ok_or(CompressError::BadBuffer)?);
        let w1 = u32::from(src.get_u16_le(start + 2).ok_or(CompressError::BadBuffer)?);
        Ok(Self {
            src,
            pos: start + 4,
            reg: (w0 << 16) | w1,
            extra: 16,
            available_bits: 32,
        })
    }

    #[inline]
    fn peek(&self, bits: u32) -> u32 {
        if bits == 0 {
            0
        } else {
            self.reg >> (32 - bits)
        }
    }

    #[inline]
    fn consume(&mut self, bits: u32) -> Result<(), CompressError> {
        if bits == 0 {
            return Ok(());
        }
        if bits as i32 > self.available_bits {
            return Err(CompressError::BadBuffer);
        }
        self.reg <<= bits;
        self.extra -= bits as i32;
        self.available_bits -= bits as i32;
        if self.extra < 0 {
            let src_len = self.src.len();
            if self.pos + 2 <= src_len {
                let w = u32::from(
                    self.src
                        .get_u16_le(self.pos)
                        .ok_or(CompressError::BadBuffer)?,
                );
                self.pos += 2;
                self.reg |= w << (-self.extra);
                self.available_bits += 16;
            } else if self.pos < src_len {
                let w = u32::from(self.src.get_u8(self.pos).ok_or(CompressError::BadBuffer)?);
                self.pos += 1;
                self.reg |= w << (-self.extra);
                self.available_bits += 8;
            }
            self.extra += 16;
        }
        Ok(())
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8, CompressError> {
        let b = self.src.get_u8(self.pos).ok_or(CompressError::BadBuffer)?;
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn read_u16(&mut self) -> Result<u16, CompressError> {
        let v = self
            .src
            .get_u16_le(self.pos)
            .ok_or(CompressError::BadBuffer)?;
        self.pos += 2;
        Ok(v)
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32, CompressError> {
        let v = self
            .src
            .get_u32_le(self.pos)
            .ok_or(CompressError::BadBuffer)?;
        self.pos += 4;
        Ok(v)
    }
}

struct HuffDecodeTable {
    /// Entry per bit length `1..=15`: `(first_code, first_index, count)`.
    first_code: [u32; HUFF_MAX_BITS + 1],
    first_index: [u16; HUFF_MAX_BITS + 1],
    count: [u16; HUFF_MAX_BITS + 1],
    symbols: [u16; HUFF_SYMBOLS],
}

impl HuffDecodeTable {
    fn from_header(header: &[u8; 256]) -> Result<Self, CompressError> {
        let mut lengths = [0u8; HUFF_SYMBOLS];
        let mut count = [0u16; HUFF_MAX_BITS + 1];
        for (i, &byte) in header.iter().enumerate() {
            let l0 = byte & 0x0F;
            let l1 = byte >> 4;
            lengths[2 * i] = l0;
            lengths[2 * i + 1] = l1;
            if l0 > 0 {
                count[l0 as usize] += 1;
            }
            if l1 > 0 {
                count[l1 as usize] += 1;
            }
        }
        // Validate Kraft sum (must equal 2^15 for a complete canonical prefix tree).
        let mut kraft = 0u32;
        for (bits, &cnt) in count.iter().enumerate().skip(1) {
            kraft += u32::from(cnt) << (HUFF_MAX_BITS - bits);
        }
        if kraft != (1u32 << HUFF_MAX_BITS) {
            return Err(CompressError::BadBuffer);
        }

        let mut first_code = [0u32; HUFF_MAX_BITS + 1];
        let mut first_index = [0u16; HUFF_MAX_BITS + 1];
        let mut next_index = [0u16; HUFF_MAX_BITS + 1];
        let mut code = 0u32;
        let mut idx = 0u16;
        for bits in 1..=HUFF_MAX_BITS {
            code <<= 1;
            first_code[bits] = code;
            first_index[bits] = idx;
            next_index[bits] = idx;
            code += u32::from(count[bits]);
            idx += count[bits];
        }

        let mut symbols = [0u16; HUFF_SYMBOLS];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let slot = next_index[len as usize] as usize;
                symbols[slot] = sym as u16;
                next_index[len as usize] += 1;
            }
        }

        Ok(Self {
            first_code,
            first_index,
            count,
            symbols,
        })
    }

    fn decode<S: ByteSource + ?Sized>(
        &self,
        reader: &mut HuffBitReader<'_, S>,
    ) -> Result<u16, CompressError> {
        let top15 = reader.peek(15);
        for bits in 1..=HUFF_MAX_BITS {
            let cnt = u32::from(self.count[bits]);
            if cnt == 0 {
                continue;
            }
            let val = top15 >> (HUFF_MAX_BITS - bits);
            let fc = self.first_code[bits];
            if val >= fc && val - fc < cnt {
                let sym = self.symbols[self.first_index[bits] as usize + (val - fc) as usize];
                reader.consume(bits as u32)?;
                return Ok(sym);
            }
        }
        Err(CompressError::BadBuffer)
    }
}

fn xpress_huff_decompress<S, D>(src: &S, dst: &mut D) -> Result<usize, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSource + ByteSink + ?Sized,
{
    xpress_huff_decompress_inner(src, dst, false)
}

fn xpress_huff_decompress_inner<S, D>(
    src: &S,
    dst: &mut D,
    allow_prefix: bool,
) -> Result<usize, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSource + ByteSink + ?Sized,
{
    let src_len = src.len();
    let dst_cap = dst.cap();
    if src_len == 0 || (allow_prefix && dst_cap == 0) {
        return Ok(0);
    }
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;

    while in_pos < src_len {
        let mut header = [0u8; 256];
        if !src.copy_at(in_pos, &mut header) {
            return Err(CompressError::BadBuffer);
        }
        let table = HuffDecodeTable::from_header(&header)?;
        let mut reader = HuffBitReader::new(src, in_pos + 256)?;
        let chunk_end = (out_pos + HUFF_CHUNK_SIZE).min(dst_cap);

        loop {
            let sym = table.decode(&mut reader)?;
            if sym < 256 {
                if out_pos >= chunk_end {
                    return if allow_prefix {
                        Ok(out_pos)
                    } else {
                        Err(CompressError::BadBuffer)
                    };
                }
                if !dst.put_u8(out_pos, sym as u8) {
                    return Err(CompressError::BadBuffer);
                }
                out_pos += 1;
                if out_pos == chunk_end {
                    break;
                }
            } else {
                let code = (sym - 256) as usize;
                if code == 0 && out_pos == dst_cap {
                    // Explicit EOF symbol 256.
                    break;
                }
                let off_bits = (code >> 4) as u32;
                let mut length = code & 0x0F;
                if code == 0 && reader.pos >= src_len && reader.reg == 0 {
                    // Explicit EOF symbol 256 at end of stream.
                    break;
                }
                let extra = reader.peek(off_bits);
                reader.consume(off_bits)?;
                let offset = ((1u32 << off_bits) | extra) as usize;
                if length == 15 {
                    let b = reader.read_u8()?;
                    if b == 255 {
                        let mut full = usize::from(reader.read_u16()?);
                        if full == 0 {
                            full = reader.read_u32()? as usize;
                        }
                        if full < 15 {
                            return Err(CompressError::BadBuffer);
                        }
                        length = full;
                    } else {
                        length = (b as usize) + 15;
                    }
                }
                length = length.checked_add(3).ok_or(CompressError::BadBuffer)?;
                if offset > out_pos {
                    return Err(CompressError::BadBuffer);
                }
                let copy = if allow_prefix {
                    length.min(dst_cap - out_pos)
                } else {
                    if out_pos + length > dst_cap {
                        return Err(CompressError::BadBuffer);
                    }
                    length
                };
                for _ in 0..copy {
                    let b = dst
                        .get_u8(out_pos - offset)
                        .ok_or(CompressError::BadBuffer)?;
                    if !dst.put_u8(out_pos, b) {
                        return Err(CompressError::BadBuffer);
                    }
                    out_pos += 1;
                }
                if out_pos == chunk_end {
                    break;
                }
            }
        }
        in_pos = reader.pos;
        if out_pos == dst_cap {
            break;
        }
    }

    Ok(out_pos)
}

/// Bit writer matching MS-XCA's two-slot 16-bit LE bit buffer, streaming
/// directly into a [`ByteSink`] with zero heap allocation.
struct HuffBitWriter<'a, D: ByteSink + ?Sized> {
    dst: &'a mut D,
    pos: usize,
    reg: u32,
    bits: u32,
    slot0: usize,
    slot1: usize,
}

impl<'a, D: ByteSink + ?Sized> HuffBitWriter<'a, D> {
    fn new(dst: &'a mut D, start: usize, header: &[u8; 256]) -> Result<Self, CompressError> {
        if start + 260 > dst.cap() {
            return Err(CompressError::BufferTooSmall);
        }
        if !dst.put_at(start, header)
            || !dst.put_u16_le(start + 256, 0)
            || !dst.put_u16_le(start + 258, 0)
        {
            return Err(CompressError::BufferTooSmall);
        }
        Ok(Self {
            dst,
            pos: start + 260,
            reg: 0,
            bits: 0,
            slot0: start + 256,
            slot1: start + 258,
        })
    }

    fn write_bits(&mut self, val: u32, count: u32) -> Result<(), CompressError> {
        if count == 0 {
            return Ok(());
        }
        // Per MS-XCA section 2.2.4, the decoder refills a 16-bit word only
        // when `extra < 0` (on the 17th bit, not the 16th). Flush a full
        // 16-bit word lazily when the next bit arrives so any intervening
        // raw length bytes sit at the exact offset the decoder reads.
        if self.bits == 16 {
            let word = (self.reg & 0xFFFF) as u16;
            if !self.dst.put_u16_le(self.slot0, word) {
                return Err(CompressError::BufferTooSmall);
            }
            self.slot0 = self.slot1;
            self.slot1 = self.pos;
            if !self.dst.put_u16_le(self.pos, 0) {
                return Err(CompressError::BufferTooSmall);
            }
            self.pos += 2;
            self.bits = 0;
            self.reg = 0;
        }
        self.reg = (self.reg << count) | (val & ((1u32 << count) - 1));
        self.bits += count;
        if self.bits > 16 {
            self.bits -= 16;
            let word = ((self.reg >> self.bits) & 0xFFFF) as u16;
            if !self.dst.put_u16_le(self.slot0, word) {
                return Err(CompressError::BufferTooSmall);
            }
            self.slot0 = self.slot1;
            self.slot1 = self.pos;
            if !self.dst.put_u16_le(self.pos, 0) {
                return Err(CompressError::BufferTooSmall);
            }
            self.pos += 2;
        }
        Ok(())
    }

    fn write_u8(&mut self, b: u8) -> Result<(), CompressError> {
        if !self.dst.put_u8(self.pos, b) {
            return Err(CompressError::BufferTooSmall);
        }
        self.pos += 1;
        Ok(())
    }

    fn write_u16(&mut self, v: u16) -> Result<(), CompressError> {
        if !self.dst.put_u16_le(self.pos, v) {
            return Err(CompressError::BufferTooSmall);
        }
        self.pos += 2;
        Ok(())
    }

    fn write_u32(&mut self, v: u32) -> Result<(), CompressError> {
        if !self.dst.put_u32_le(self.pos, v) {
            return Err(CompressError::BufferTooSmall);
        }
        self.pos += 4;
        Ok(())
    }

    fn finish(self) -> Result<usize, CompressError> {
        let word = if self.bits > 0 {
            ((self.reg << (16 - self.bits)) & 0xFFFF) as u16
        } else {
            0
        };
        if !self.dst.put_u16_le(self.slot0, word) || !self.dst.put_u16_le(self.slot1, 0) {
            return Err(CompressError::BufferTooSmall);
        }
        Ok(self.pos)
    }
}

/// Build length-limited (<= 15 bits) canonical Huffman code lengths for `freqs`
/// using fallible workspace allocation.
fn build_huff_lengths(freqs: &[u32; HUFF_SYMBOLS]) -> Result<[u8; HUFF_SYMBOLS], CompressError> {
    let mut active_count = 0usize;
    for &f in freqs {
        if f > 0 {
            active_count += 1;
        }
    }
    if active_count == 0 {
        // Fallback: symbol 256 (EOF) + symbol 0 each get length 1.
        let mut lens = [0u8; HUFF_SYMBOLS];
        lens[0] = 1;
        lens[256] = 1;
        return Ok(lens);
    }
    let mut active: Vec<(u32, usize)> = Vec::new();
    active
        .try_reserve_exact(active_count)
        .map_err(|_| CompressError::InsufficientResources)?;
    for (sym, &f) in freqs.iter().enumerate() {
        if f > 0 {
            active.push((f, sym));
        }
    }
    if active.len() == 1 {
        let mut lens = [0u8; HUFF_SYMBOLS];
        let only = active[0].1;
        let other = if only == 0 { 256 } else { 0 };
        lens[only] = 1;
        lens[other] = 1;
        return Ok(lens);
    }

    // Standard Huffman tree using sorted nodes, then clamp to <= 15 bits via
    // Kraft-sum repair if needed.
    struct Node {
        left: usize,
        right: usize,
    }
    let mut nodes: Vec<Node> = Vec::new();
    nodes
        .try_reserve_exact(active.len() * 2)
        .map_err(|_| CompressError::InsufficientResources)?;
    let mut heap: Vec<(u64, usize)> = Vec::new();
    heap.try_reserve_exact(active.len())
        .map_err(|_| CompressError::InsufficientResources)?;
    for &(f, sym) in &active {
        let id = nodes.len();
        nodes.push(Node {
            left: usize::MAX,
            right: sym,
        });
        heap.push((u64::from(f), id));
    }
    while heap.len() > 1 {
        heap.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let (f1, n1) = heap.pop().unwrap();
        let (f2, n2) = heap.pop().unwrap();
        let id = nodes.len();
        nodes.push(Node {
            left: n1,
            right: n2,
        });
        heap.push((f1 + f2, id));
    }

    let mut lens = [0u8; HUFF_SYMBOLS];
    let root = heap[0].1;
    let mut stack: Vec<(usize, u8)> = Vec::new();
    stack
        .try_reserve_exact(nodes.len())
        .map_err(|_| CompressError::InsufficientResources)?;
    stack.push((root, 0u8));
    let mut over = false;
    while let Some((id, depth)) = stack.pop() {
        let node = &nodes[id];
        if node.left == usize::MAX {
            let d = depth.max(1);
            if d as usize > HUFF_MAX_BITS {
                over = true;
            }
            lens[node.right] = d.min(HUFF_MAX_BITS as u8);
        } else {
            stack.push((node.left, depth + 1));
            stack.push((node.right, depth + 1));
        }
    }

    if over {
        // Repair Kraft sum to exactly 2^15 when depths were clamped to 15.
        let target = 1u32 << HUFF_MAX_BITS;
        let kraft = |l: &[u8; HUFF_SYMBOLS]| -> u32 {
            l.iter()
                .filter(|&&b| b > 0)
                .map(|&b| 1u32 << (HUFF_MAX_BITS - b as usize))
                .sum()
        };
        active.sort_unstable_by_key(|&(f, _)| f);
        while kraft(&lens) > target {
            // Lengthen the lowest-frequency symbol with len < 15.
            for &(_, sym) in &active {
                if lens[sym] < HUFF_MAX_BITS as u8 {
                    lens[sym] += 1;
                    break;
                }
            }
        }
        while kraft(&lens) < target {
            // Shorten the highest-frequency symbol whose halving doesn't overshoot.
            let diff = target - kraft(&lens);
            let mut changed = false;
            for &(_, sym) in active.iter().rev() {
                let l = lens[sym] as usize;
                if l > 1 && (1u32 << (HUFF_MAX_BITS - l)) <= diff {
                    lens[sym] -= 1;
                    changed = true;
                    break;
                }
            }
            if !changed {
                break;
            }
        }
    }

    Ok(lens)
}

fn build_canonical_codes(lengths: &[u8; HUFF_SYMBOLS]) -> [u16; HUFF_SYMBOLS] {
    let mut count = [0u16; HUFF_MAX_BITS + 1];
    for &l in lengths {
        if l > 0 {
            count[l as usize] += 1;
        }
    }
    let mut next_code = [0u16; HUFF_MAX_BITS + 1];
    let mut code = 0u16;
    for bits in 1..=HUFF_MAX_BITS {
        code = code.wrapping_shl(1);
        next_code[bits] = code;
        code = code.wrapping_add(count[bits]);
    }
    let mut codes = [0u16; HUFF_SYMBOLS];
    for (sym, &l) in lengths.iter().enumerate() {
        if l > 0 {
            codes[sym] = next_code[l as usize];
            next_code[l as usize] += 1;
        }
    }
    codes
}

enum HuffToken {
    Lit(u8),
    Match { off: usize, len: usize },
}

fn xpress_huff_compress<S, D>(src: &S, dst: &mut D) -> Result<usize, CompressError>
where
    S: ByteSource + ?Sized,
    D: ByteSink + ?Sized,
{
    let src_len = src.len();
    if src_len == 0 {
        return Ok(0);
    }
    let mut out_pos = 0usize;
    let mut base = 0usize;

    while base < src_len {
        let end = (base + HUFF_CHUNK_SIZE).min(src_len);
        let is_last = end == src_len;

        // Pass 1: LZ77 tokenize chunk + count symbol frequencies.
        let mut head = [u32::MAX; 4096];
        let mut tokens: Vec<HuffToken> = Vec::new();
        tokens
            .try_reserve_exact(end - base)
            .map_err(|_| CompressError::InsufficientResources)?;
        let mut freqs = [0u32; HUFF_SYMBOLS];
        let mut pos = base;

        while pos < end {
            let mut best_len = 0usize;
            let mut best_off = 0usize;
            if pos > base && pos + 3 <= end {
                let b0 = src.get_u8(pos).ok_or(CompressError::BadBuffer)?;
                let b1 = src.get_u8(pos + 1).ok_or(CompressError::BadBuffer)?;
                let b2 = src.get_u8(pos + 2).ok_or(CompressError::BadBuffer)?;
                let h = hash3(b0, b1, b2) & 4095;
                let prev = head[h];
                head[h] = pos as u32;
                let max_off = pos.min(65535);
                let max_len = (end - pos).min(0xFFFF);

                let candidates = [
                    (prev != u32::MAX && (prev as usize) < pos).then_some(prev as usize),
                    Some(pos - 1),
                ];
                for cand in candidates.into_iter().flatten() {
                    let off = pos - cand;
                    if off == 0 || off > max_off {
                        continue;
                    }
                    let mut mlen = 0usize;
                    while mlen < max_len && src.get_u8(cand + mlen) == src.get_u8(pos + mlen) {
                        mlen += 1;
                    }
                    if mlen >= 3 && mlen > best_len {
                        best_len = mlen;
                        best_off = off;
                    }
                }
            } else if pos + 3 <= end {
                let b0 = src.get_u8(pos).ok_or(CompressError::BadBuffer)?;
                let b1 = src.get_u8(pos + 1).ok_or(CompressError::BadBuffer)?;
                let b2 = src.get_u8(pos + 2).ok_or(CompressError::BadBuffer)?;
                let h = hash3(b0, b1, b2) & 4095;
                head[h] = pos as u32;
            }

            if best_len >= 3 {
                let off_bits = (usize::BITS - 1 - best_off.leading_zeros()) as usize;
                let len_code = (best_len - 3).min(15);
                let sym = 256 + ((off_bits << 4) | len_code);
                freqs[sym] += 1;
                tokens.push(HuffToken::Match {
                    off: best_off,
                    len: best_len,
                });
                pos += best_len;
            } else {
                let b = src.get_u8(pos).ok_or(CompressError::BadBuffer)?;
                freqs[b as usize] += 1;
                tokens.push(HuffToken::Lit(b));
                pos += 1;
            }
        }
        if is_last {
            freqs[256] += 1;
        }

        // Pass 2: Build canonical Huffman table & stream chunk directly to `dst`.
        let lengths = build_huff_lengths(&freqs)?;
        let codes = build_canonical_codes(&lengths);
        let mut header = [0u8; 256];
        for (i, byte) in header.iter_mut().enumerate() {
            *byte = (lengths[2 * i] & 0x0F) | ((lengths[2 * i + 1] & 0x0F) << 4);
        }

        let mut writer = HuffBitWriter::new(dst, out_pos, &header)?;
        for tok in tokens {
            match tok {
                HuffToken::Lit(b) => {
                    let sym = b as usize;
                    writer.write_bits(u32::from(codes[sym]), u32::from(lengths[sym]))?;
                }
                HuffToken::Match { off, len } => {
                    let off_bits = usize::BITS - 1 - off.leading_zeros();
                    let len_minus_3 = len - 3;
                    let len_code = len_minus_3.min(15);
                    let sym = 256 + (((off_bits as usize) << 4) | len_code);
                    writer.write_bits(u32::from(codes[sym]), u32::from(lengths[sym]))?;
                    if off_bits > 0 {
                        let extra = (off as u32) & ((1u32 << off_bits) - 1);
                        writer.write_bits(extra, off_bits)?;
                    }
                    if len_minus_3 >= 15 {
                        let rem = len_minus_3 - 15;
                        if rem < 255 {
                            writer.write_u8(rem as u8)?;
                        } else if len_minus_3 <= u16::MAX as usize {
                            writer.write_u8(255)?;
                            writer.write_u16(len_minus_3 as u16)?;
                        } else {
                            writer.write_u8(255)?;
                            writer.write_u16(0)?;
                            writer.write_u32(len_minus_3 as u32)?;
                        }
                    }
                }
            }
        }
        if is_last {
            writer.write_bits(u32::from(codes[256]), u32::from(lengths[256]))?;
        }

        out_pos = writer.finish()?;
        base = end;
    }

    Ok(out_pos)
}

#[inline]
fn hash3(a: u8, b: u8, c: u8) -> usize {
    let v = u32::from(a) | (u32::from(b) << 8) | (u32::from(c) << 16);
    ((v.wrapping_mul(2_654_435_761)) >> 16) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Custom non-slice `ByteSource` / `ByteSink` test double exercising the
    /// streaming `*_io` entry points used by `ForeignSlice` / `ForeignSliceMut`.
    struct MockForeign(Vec<u8>);

    impl ByteSource for MockForeign {
        fn len(&self) -> usize {
            self.0.len()
        }
        fn get_u8(&self, offset: usize) -> Option<u8> {
            self.0.get(offset).copied()
        }
    }

    impl ByteSink for MockForeign {
        fn cap(&self) -> usize {
            self.0.len()
        }
        fn put_at(&mut self, offset: usize, src: &[u8]) -> bool {
            let Some(end) = offset.checked_add(src.len()) else {
                return false;
            };
            let Some(dst) = self.0.get_mut(offset..end) else {
                return false;
            };
            dst.copy_from_slice(src);
            true
        }
    }

    #[test]
    fn streaming_io_round_trip_all_formats() {
        let mut payload = Vec::new();
        for i in 0..8192usize {
            payload.push(if i % 7 == 0 {
                (i as u8).wrapping_mul(19)
            } else {
                b"NTFS_STREAMING_COMPRESS_IO_TEST!"[i & 31]
            });
        }
        let src = MockForeign(payload.clone());
        for fmt in [
            COMPRESSION_FORMAT_LZNT1,
            COMPRESSION_FORMAT_XPRESS,
            COMPRESSION_FORMAT_XPRESS_HUFF,
        ] {
            let mut comp = MockForeign(vec![0u8; payload.len() * 2 + 1024]);
            let outcome = compress_buffer_io(fmt, &src, &mut comp, 4096).unwrap();
            comp.0.truncate(outcome.written);
            let mut out = MockForeign(vec![0xCCu8; payload.len()]);
            let got = decompress_buffer_io(fmt, &comp, &mut out, 4096).unwrap();
            assert_eq!(got, payload.len());
            assert_eq!(out.0, payload);
            let mut frag = MockForeign(vec![0xDDu8; 512]);
            let fgot = decompress_fragment_io(fmt, &comp, &mut frag, 300, 4096).unwrap();
            assert_eq!(fgot, 512);
            assert_eq!(&frag.0[..], &payload[300..812]);
        }
    }

    fn round_trip_all(data: &[u8]) {
        for fmt in [
            COMPRESSION_FORMAT_LZNT1,
            COMPRESSION_FORMAT_XPRESS,
            COMPRESSION_FORMAT_XPRESS_HUFF,
        ] {
            let mut comp = vec![0u8; data.len() * 2 + 1024];
            let res = compress_buffer(fmt, data, &mut comp, 4096).expect("compress");
            let mut decomp = vec![0xAAu8; data.len()];
            let n = decompress_buffer(fmt, &comp[..res.written], &mut decomp, 4096)
                .expect("decompress");
            assert_eq!(n, data.len(), "fmt={fmt}");
            assert_eq!(&decomp[..n], data, "fmt={fmt}");
        }
    }

    #[test]
    fn workspace_validation() {
        assert_eq!(workspace_size(0), Err(CompressError::InvalidParameter));
        assert_eq!(workspace_size(1), Err(CompressError::InvalidParameter));
        assert_eq!(
            workspace_size(5),
            Err(CompressError::UnsupportedCompression)
        );
        assert_eq!(
            workspace_size(COMPRESSION_FORMAT_LZNT1 | 0x0500),
            Err(CompressError::NotSupported)
        );
        assert!(workspace_size(COMPRESSION_FORMAT_LZNT1).is_ok());
        assert!(workspace_size(COMPRESSION_FORMAT_XPRESS).is_ok());
        assert!(workspace_size(COMPRESSION_FORMAT_XPRESS_HUFF).is_ok());
    }

    #[test]
    fn round_trip_varied_payloads() {
        round_trip_all(b"");
        round_trip_all(b"a");
        round_trip_all(b"Hello, NTFS compression world! Hello, NTFS compression world!");
        // All zeros (LZNT1 must report all_zeros = true).
        let zeros = vec![0u8; 16384];
        round_trip_all(&zeros);
        let mut comp = vec![0u8; 4096];
        let out = compress_buffer(COMPRESSION_FORMAT_LZNT1, &zeros, &mut comp, 4096).unwrap();
        assert!(out.all_zeros);
        assert!(out.written < 256);

        // Long repeating runs (exercises > 255 byte matches in XPRESS + LZNT1).
        let mut long_run = vec![b'X'; 5000];
        long_run.extend_from_slice(b"tail");
        round_trip_all(&long_run);

        // Incompressible pseudo-random bytes spanning multiple 4 KiB chunks.
        let mut rng = 0x1234_5678_9ABC_DEF0u64;
        let mut random = vec![0u8; 10_000];
        for b in &mut random {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (rng >> 33) as u8;
        }
        round_trip_all(&random);

        // Multi-chunk repetitive text (> 64 KiB for XPRESS Huffman multi-chunk).
        let pattern = b"NTFS $DATA compressed run test 0123456789 ABCDEF\n";
        let mut big = Vec::new();
        big.try_reserve_exact(70_000).unwrap();
        while big.len() < 70_000 {
            big.extend_from_slice(pattern);
        }
        round_trip_all(&big);
    }

    #[test]
    fn lznt1_zero_padded_tail_and_fragments() {
        let mut data = Vec::new();
        data.try_reserve_exact(12_000).unwrap();
        for i in 0..12_000usize {
            data.push(((i / 17) ^ (i % 7)) as u8);
        }
        // NTFS pads compressed compression units with zero bytes to cluster boundary.
        let mut comp = vec![0u8; 16_384];
        let out = compress_buffer(COMPRESSION_FORMAT_LZNT1, &data, &mut comp, 4096).unwrap();
        assert!(out.written < data.len());
        // Decompress passing the FULL zero-padded buffer (like NTFS does).
        let mut full = vec![0u8; data.len()];
        let n = decompress_buffer(COMPRESSION_FORMAT_LZNT1, &comp, &mut full, 4096).unwrap();
        assert_eq!(n, data.len());
        assert_eq!(full, data);

        // Fragment decompression across chunk boundaries.
        for (off, len) in [(0, 100), (4000, 300), (4096, 4096), (8190, 2000)] {
            for fmt in [
                COMPRESSION_FORMAT_LZNT1,
                COMPRESSION_FORMAT_XPRESS,
                COMPRESSION_FORMAT_XPRESS_HUFF,
            ] {
                let mut cbuf = vec![0u8; data.len() * 2 + 1024];
                let r = compress_buffer(fmt, &data, &mut cbuf, 4096).unwrap();
                let mut frag = vec![0u8; len];
                let got =
                    decompress_fragment(fmt, &cbuf[..r.written], &mut frag, off, 4096).unwrap();
                assert_eq!(got, len);
                assert_eq!(&frag[..got], &data[off as usize..off as usize + len]);
            }
        }
    }

    #[test]
    fn malformed_inputs_rejected() {
        let mut out = [0u8; 64];
        // Bad LZNT1 signature nibble.
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_LZNT1,
                &[0x01, 0xF0, 0x00, 0x41],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Truncated LZNT1 chunk.
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_LZNT1,
                &[0x10, 0xB0, 0x00],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Back-reference before start of chunk.
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_LZNT1,
                &[0x02, 0xB0, 0x01, 0x00, 0x00],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Invalid XPRESS Huffman header (all-zero table -> Kraft sum 0).
        let bad_huff = [0u8; 260];
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS_HUFF, &bad_huff, &mut out, 4096),
            Err(CompressError::BadBuffer)
        );
    }

    #[test]
    fn lznt1_ms_xca_wire_vector() {
        // Hand-constructed MS-XCA section 2.5 LZNT1 stream:
        // "aaaaaaaaaa" (10 'a' bytes):
        //   header = 0xB003 (compressed, 4-byte payload)
        //   flags  = 0x02 (bit 0 = literal 'a', bit 1 = copy token)
        //   token  = 0x0006 (out_pos=1 -> disp_bits=4, len_bits=12 -> off=1, len=6+3=9)
        //   trailer = 0x0000
        let wire = [0x03, 0xB0, 0x02, b'a', 0x06, 0x00, 0x00, 0x00];
        let mut out = [0u8; 16];
        let n = decompress_buffer(COMPRESSION_FORMAT_LZNT1, &wire, &mut out, 4096).unwrap();
        assert_eq!(n, 10);
        assert_eq!(&out[..10], b"aaaaaaaaaa");
    }

    #[test]
    fn api_validation_engines_and_fragment_boundaries() {
        // Remaining valid (format, engine) workspace combinations.
        assert_eq!(
            workspace_size(COMPRESSION_FORMAT_LZNT1 | COMPRESSION_ENGINE_MAXIMUM),
            Ok((0x1_0020, 0x1000))
        );
        assert_eq!(
            workspace_size(COMPRESSION_FORMAT_XPRESS | COMPRESSION_ENGINE_MAXIMUM),
            Ok((0x1_0000, 0x0000))
        );
        assert_eq!(
            workspace_size(COMPRESSION_FORMAT_XPRESS | COMPRESSION_ENGINE_HIBER),
            Ok((0xEF27, 0x0000))
        );
        assert_eq!(
            workspace_size(COMPRESSION_FORMAT_XPRESS_HUFF | COMPRESSION_ENGINE_MAXIMUM),
            Ok((0x2_8A5F, 0x1429))
        );
        assert_eq!(
            workspace_size(COMPRESSION_FORMAT_XPRESS_HUFF | COMPRESSION_ENGINE_HIBER),
            Ok((0x2_8A5F, 0x1429))
        );

        let mut buf = [0u8; 64];
        // compress_buffer validation errors.
        assert_eq!(
            compress_buffer(COMPRESSION_FORMAT_NONE, b"abc", &mut buf, 4096),
            Err(CompressError::InvalidParameter)
        );
        assert_eq!(
            compress_buffer(5, b"abc", &mut buf, 4096),
            Err(CompressError::UnsupportedCompression)
        );
        assert_eq!(
            compress_buffer(COMPRESSION_FORMAT_LZNT1 | 0x0500, b"abc", &mut buf, 4096),
            Err(CompressError::NotSupported)
        );

        // decompress_buffer validation errors.
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_DEFAULT, b"abc", &mut buf, 4096),
            Err(CompressError::InvalidParameter)
        );
        assert_eq!(
            decompress_buffer(5, b"abc", &mut buf, 4096),
            Err(CompressError::UnsupportedCompression)
        );

        // decompress_fragment validation errors & non-standard chunk_size fallback.
        assert_eq!(
            decompress_fragment(COMPRESSION_FORMAT_NONE, b"abc", &mut buf, 0, 4096),
            Err(CompressError::InvalidParameter)
        );
        assert_eq!(
            decompress_fragment(5, b"abc", &mut buf, 0, 4096),
            Err(CompressError::UnsupportedCompression)
        );
        assert_eq!(normalize_lznt1_chunk(0), DEFAULT_CHUNK_SIZE);
        assert_eq!(normalize_lznt1_chunk(1234), DEFAULT_CHUNK_SIZE);

        // Fragment past end of decompressed stream returns Ok(0).
        let payload = b"hello world hello world hello world!";
        for fmt in [
            COMPRESSION_FORMAT_LZNT1,
            COMPRESSION_FORMAT_XPRESS,
            COMPRESSION_FORMAT_XPRESS_HUFF,
        ] {
            let mut comp = vec![0u8; 512];
            let r = compress_buffer(fmt, payload, &mut comp, 0).unwrap();
            let mut frag = [0u8; 16];
            let got = decompress_fragment(fmt, &comp[..r.written], &mut frag, 100, 0).unwrap();
            assert_eq!(got, 0, "fmt={fmt}");
        }

        // Prefix decompression stopping at exact dst boundary (allow_prefix=true)
        // across literals and matches for XPRESS and XPRESS_HUFF.
        let mut xpress_comp = vec![0u8; 512];
        let xr =
            compress_buffer(COMPRESSION_FORMAT_XPRESS, payload, &mut xpress_comp, 4096).unwrap();
        let mut small = [0u8; 5];
        assert_eq!(
            decompress_fragment(
                COMPRESSION_FORMAT_XPRESS,
                &xpress_comp[..xr.written],
                &mut small,
                0,
                4096
            ),
            Ok(5)
        );
        assert_eq!(&small, &payload[..5]);

        // Decompress XPRESS Huffman into an oversized buffer to exercise explicit EOF symbol 256.
        let mut huff_comp = vec![0u8; 512];
        let hr = compress_buffer(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            payload,
            &mut huff_comp,
            4096,
        )
        .unwrap();
        let mut oversized = vec![0u8; payload.len() + 32];
        let got = decompress_buffer(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            &huff_comp[..hr.written],
            &mut oversized,
            4096,
        )
        .unwrap();
        assert_eq!(got, payload.len());
        assert_eq!(&oversized[..got], payload);
    }

    #[test]
    fn lznt1_error_and_fragment_edge_cases() {
        assert_eq!(lznt1_compress_chunk(&[], &mut []), Some(0));
        // Space exhausted right before emitting a 2-byte copy token.
        assert_eq!(lznt1_compress_chunk(b"aaaaaa", &mut [0u8; 2]), None);

        // BufferTooSmall for compressed and uncompressed chunks.
        let rep = vec![b'A'; 64];
        let mut tiny = [0u8; 4];
        assert_eq!(
            compress_buffer(COMPRESSION_FORMAT_LZNT1, &rep, &mut tiny, 4096),
            Err(CompressError::BufferTooSmall)
        );
        let uncomp = b"abcdefgh";
        assert_eq!(
            compress_buffer(COMPRESSION_FORMAT_LZNT1, uncomp, &mut tiny, 4096),
            Err(CompressError::BufferTooSmall)
        );

        // Uncompressed chunk exceeding output buffer.
        let mut out = [0u8; 2];
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_LZNT1,
                &[0x03, 0x30, b'a', b'b', b'c', b'd'],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Compressed chunk literal overflow.
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_LZNT1,
                &[0x03, 0xB0, 0x00, b'a', b'b', b'c'],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Compressed chunk match exceeding output buffer.
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_LZNT1,
                &[0x03, 0xB0, 0x02, b'a', 0x06, 0x00],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Fragment decompression: 0x0000 terminator, bad signature, truncated chunk.
        let mut frag = [0u8; 32];
        let wire_term = [0x03, 0xB0, 0x02, b'a', 0x06, 0x00, 0x00, 0x00];
        assert_eq!(
            decompress_fragment(COMPRESSION_FORMAT_LZNT1, &wire_term, &mut frag, 0, 4096),
            Ok(10)
        );
        assert_eq!(
            decompress_fragment(
                COMPRESSION_FORMAT_LZNT1,
                &[0x01, 0xF0, 0x00, 0x41],
                &mut frag,
                0,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        assert_eq!(
            decompress_fragment(
                COMPRESSION_FORMAT_LZNT1,
                &[0x10, 0xB0, 0x00],
                &mut frag,
                0,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
    }

    #[test]
    fn xpress_lz_buffer_too_small_and_malformed_and_32bit_len() {
        // Payload containing literals, short match, nibble match, 1-byte ext match, and u16 ext match.
        let mut src = Vec::new();
        src.extend_from_slice(b"abc");
        src.extend_from_slice(&[b'a'; 12]); // short + nibble
        src.extend_from_slice(&[b'b'; 40]); // 1-byte extra length
        src.extend_from_slice(&[b'c'; 320]); // 255 + u16 extra length
        let mut full = vec![0u8; 1024];
        let written = compress_buffer(COMPRESSION_FORMAT_XPRESS, &src, &mut full, 4096)
            .unwrap()
            .written;
        // Every capacity smaller than `written` must fail with BufferTooSmall.
        for cap in 0..written {
            let mut small = vec![0u8; cap];
            assert_eq!(
                compress_buffer(COMPRESSION_FORMAT_XPRESS, &src, &mut small, 4096),
                Err(CompressError::BufferTooSmall),
                "cap={cap}"
            );
        }

        // Decompress error paths.
        let mut out = [0u8; 64];
        // Truncated indicator (< 4 bytes).
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS, &[1, 2], &mut out, 4096),
            Err(CompressError::BadBuffer)
        );
        // Literal overflow into 0-byte dst (allow_prefix=false).
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS,
                &[0x00, 0x00, 0x00, 0x00, b'a'],
                &mut [],
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Truncated 2-byte match token (MSB bit = 1 -> match).
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS,
                &[0x00, 0x00, 0x00, 0x80, 0x00],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Truncated nibble byte (literal 'a', then match with low_len=7, missing nibble).
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS,
                &[0x00, 0x00, 0x00, 0x40, b'a', 0x07, 0x00],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Truncated extra length byte (nib == 15, missing byte).
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS,
                &[0x00, 0x00, 0x00, 0x40, b'a', 0x07, 0x00, 0x0F],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Truncated u16 length (b == 255, missing u16).
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS,
                &[0x00, 0x00, 0x00, 0x40, b'a', 0x07, 0x00, 0x0F, 0xFF, 0x00],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Truncated u32 length (b == 255, u16 == 0, missing u32).
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS,
                &[
                    0x00, 0x00, 0x00, 0x40, b'a', 0x07, 0x00, 0x0F, 0xFF, 0x00, 0x00, 0x01
                ],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Invalid 32-bit length (< 22).
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS,
                &[
                    0x00, 0x00, 0x00, 0x40, b'a', 0x07, 0x00, 0x0F, 0xFF, 0x00, 0x00, 10, 0, 0, 0
                ],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Valid 32-bit extended length (MS-XCA): literal 'a' + match off=1, len_minus_3=30 -> 34 'a's.
        let valid_u32 = [
            0x00, 0x00, 0x00, 0x40, b'a', 0x07, 0x00, 0x0F, 0xFF, 0x00, 0x00, 30, 0, 0, 0,
        ];
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS, &valid_u32, &mut out, 4096),
            Ok(34)
        );
        assert_eq!(&out[..34], &[b'a'; 34]);
        // Match offset > out_pos.
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS,
                &[0x00, 0x00, 0x00, 0x80, 0x00, 0x00],
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
        // Match expanding past dst.len().
        let mut tiny_out = [0u8; 10];
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS, &valid_u32, &mut tiny_out, 4096),
            Err(CompressError::BadBuffer)
        );
    }

    #[test]
    fn xpress_huff_edge_cases_kraft_repair_and_32bit_len() {
        // build_huff_lengths with 0 and 1 active symbols.
        let empty = build_huff_lengths(&[0u32; HUFF_SYMBOLS]).unwrap();
        assert_eq!(empty[0], 1);
        assert_eq!(empty[256], 1);

        let mut single0 = [0u32; HUFF_SYMBOLS];
        single0[0] = 5;
        let l0 = build_huff_lengths(&single0).unwrap();
        assert_eq!(l0[0], 1);
        assert_eq!(l0[256], 1);

        let mut single_a = [0u32; HUFF_SYMBOLS];
        single_a[b'A' as usize] = 5;
        let la = build_huff_lengths(&single_a).unwrap();
        assert_eq!(la[b'A' as usize], 1);
        assert_eq!(la[0], 1);

        // Fibonacci frequencies for 20 symbols produce an unclamped Huffman depth > 15,
        // exercising depth clamping and Kraft-sum repair.
        let mut fib_freqs = [0u32; HUFF_SYMBOLS];
        let (mut f0, mut f1) = (1u32, 1u32);
        for slot in fib_freqs.iter_mut().take(20) {
            *slot = f0;
            let next = f0 + f1;
            f0 = f1;
            f1 = next;
        }
        let clamped = build_huff_lengths(&fib_freqs).unwrap();
        let kraft: u32 = clamped
            .iter()
            .filter(|&&b| b > 0)
            .map(|&b| {
                assert!(b as usize <= HUFF_MAX_BITS);
                1u32 << (HUFF_MAX_BITS - b as usize)
            })
            .sum();
        assert_eq!(kraft, 1u32 << HUFF_MAX_BITS);

        // Compress buffer too small for XPRESS Huffman.
        let mut tiny = [0u8; 10];
        assert_eq!(
            compress_buffer(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                b"hello world",
                &mut tiny,
                4096
            ),
            Err(CompressError::BufferTooSmall)
        );

        // Truncated header (< 256 bytes) and missing initial 4 bitstream bytes.
        let mut out = [0u8; 64];
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS_HUFF, &[0u8; 100], &mut out, 4096),
            Err(CompressError::BadBuffer)
        );
        let mut valid_hdr = [0u8; 256];
        // Symbols 0 ('\0') and 256 (EOF) both length 1.
        valid_hdr[0] = 0x01;
        valid_hdr[128] = 0x01;
        let mut short_stream = valid_hdr.to_vec();
        short_stream.extend_from_slice(&[0u8; 2]);
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                &short_stream,
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );

        // Hand-craft a valid XPRESS Huffman stream with:
        //   sym b'a' (len 2, code 00), sym 256 (EOF, len 2, code 01),
        //   sym 256+15 (off_bits=0 => off=1, len_code=15 => extended len, len 1, code 1).
        let mut lens = [0u8; HUFF_SYMBOLS];
        lens[b'a' as usize] = 2;
        lens[256] = 2;
        lens[256 + 15] = 1;
        let codes = build_canonical_codes(&lens);
        let mut hdr = [0u8; 256];
        for (i, byte) in hdr.iter_mut().enumerate() {
            *byte = (lens[2 * i] & 0x0F) | ((lens[2 * i + 1] & 0x0F) << 4);
        }

        let make_stream = |build: &dyn Fn(&mut HuffBitWriter<'_, [u8]>)| -> Vec<u8> {
            let mut buf = vec![0u8; 512];
            let mut w = HuffBitWriter::new(buf.as_mut_slice(), 0, &hdr).unwrap();
            build(&mut w);
            let len = w.finish().unwrap();
            buf.truncate(len);
            buf
        };

        // Encode literal 'a' + 32-bit extended match (len_minus_3 = 20 => 23 bytes) + EOF.
        let wire_u32 = make_stream(&|w| {
            w.write_bits(0, 0).unwrap(); // no-op coverage
            w.write_bits(u32::from(codes[b'a' as usize]), 2).unwrap();
            w.write_bits(u32::from(codes[256 + 15]), 1).unwrap();
            w.write_u8(255).unwrap();
            w.write_u16(0).unwrap();
            w.write_u32(20).unwrap();
            w.write_bits(u32::from(codes[256]), 2).unwrap();
        });
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS_HUFF, &wire_u32, &mut out, 4096),
            Ok(24)
        );
        assert_eq!(&out[..24], &[b'a'; 24]);

        // Same stream into a too-small dst fails with BadBuffer (match overflow).
        let mut too_small = [0u8; 10];
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                &wire_u32,
                &mut too_small,
                4096
            ),
            Err(CompressError::BadBuffer)
        );

        // Invalid u32 extended length (< 15) -> BadBuffer.
        let bad_len_wire = make_stream(&|w| {
            w.write_bits(u32::from(codes[b'a' as usize]), 2).unwrap();
            w.write_bits(u32::from(codes[256 + 15]), 1).unwrap();
            w.write_u8(255).unwrap();
            w.write_u16(0).unwrap();
            w.write_u32(5).unwrap();
        });
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                &bad_len_wire,
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );

        // Truncated u8, u16, u32 extended lengths -> BadBuffer.
        let trunc_u8 = make_stream(&|w| {
            w.write_bits(u32::from(codes[b'a' as usize]), 2).unwrap();
            w.write_bits(u32::from(codes[256 + 15]), 1).unwrap();
        });
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS_HUFF, &trunc_u8, &mut out, 4096),
            Err(CompressError::BadBuffer)
        );
        let mut trunc_u16 = trunc_u8.clone();
        trunc_u16.push(255);
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS_HUFF, &trunc_u16, &mut out, 4096),
            Err(CompressError::BadBuffer)
        );
        let mut trunc_u32 = trunc_u16.clone();
        trunc_u32.extend_from_slice(&[0, 0, 1]);
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS_HUFF, &trunc_u32, &mut out, 4096),
            Err(CompressError::BadBuffer)
        );

        // Match before start of output (offset > out_pos) -> BadBuffer.
        let bad_off_wire = make_stream(&|w| {
            w.write_bits(u32::from(codes[256 + 15]), 1).unwrap();
            w.write_u8(0).unwrap();
        });
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                &bad_off_wire,
                &mut out,
                4096
            ),
            Err(CompressError::BadBuffer)
        );

        // Literal overflow into 0-byte dst (allow_prefix=false) -> BadBuffer.
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS_HUFF, &wire_u32, &mut [], 4096),
            Err(CompressError::BadBuffer)
        );

        // Odd-length bitstream refill (triggers the 1-byte tail branch in HuffBitReader::consume).
        let mut odd_wire = make_stream(&|w| {
            for _ in 0..10 {
                w.write_bits(u32::from(codes[b'a' as usize]), 2).unwrap();
            }
            w.write_bits(u32::from(codes[256]), 2).unwrap();
        });
        // Truncate final trailing zero padding byte so bitstream has odd length after header+4.
        odd_wire.pop();
        let mut odd_out = [0u8; 16];
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                &odd_wire,
                &mut odd_out,
                4096
            ),
            Ok(10)
        );
        assert_eq!(&odd_out[..10], &[b'a'; 10]);
    }

    #[test]
    fn fragment_huge_offset_fails_gracefully() {
        let src = [0u8; 32];
        let mut out = [0u8; 64];
        assert_eq!(
            decompress_fragment(
                COMPRESSION_FORMAT_XPRESS,
                &src,
                &mut out,
                u32::MAX - 16,
                4096
            ),
            Err(CompressError::InsufficientResources)
        );
        assert_eq!(
            decompress_fragment(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                &src,
                &mut out,
                128 * 1024 * 1024,
                4096
            ),
            Err(CompressError::InsufficientResources)
        );
    }

    #[test]
    fn xpress_huff_truncated_stream_does_not_fabricate_zeros() {
        // Assign 1-bit code `0` to literal 'A' (0x41) and 1-bit code `1` to
        // literal 'B' (0x42), with NO EOF symbol. A 4-byte all-zero bitstream
        // provides only 32 real bits (= 32 'A's); attempting to fill a 64-byte
        // output buffer MUST fail with `BadBuffer` rather than fabricating 32
        // more zero bits past EOF.
        let mut hdr = [0u8; 256];
        // Symbol 0x41 (odd): high nibble of hdr[0x41 / 2]
        hdr[0x41 / 2] |= 1 << 4;
        // Symbol 0x42 (even): low nibble of hdr[0x42 / 2]
        hdr[0x42 / 2] |= 1;
        let mut src = Vec::new();
        src.try_reserve_exact(260).unwrap();
        src.extend_from_slice(&hdr);
        src.extend_from_slice(&[0u8; 4]);
        let mut out = [0u8; 64];
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS_HUFF, &src, &mut out, 4096),
            Err(CompressError::BadBuffer)
        );
    }

    #[test]
    fn xpress_lz_truncated_after_indicator_returns_bad_buffer() {
        let mut out = [0u8; 16];
        assert_eq!(
            decompress_buffer(COMPRESSION_FORMAT_XPRESS, &[0, 0, 0, 0], &mut out, 4096),
            Err(CompressError::BadBuffer)
        );
        assert_eq!(
            decompress_fragment(COMPRESSION_FORMAT_XPRESS, &[0, 0, 0, 0], &mut out, 0, 4096),
            Err(CompressError::BadBuffer)
        );
        // Truncated right after an indicator word following a valid literal block.
        let mut out2 = [0u8; 64];
        let mut with_second_indicator = vec![0u8; 4 + 32 + 4];
        for (i, b) in with_second_indicator[4..36].iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        assert_eq!(
            decompress_buffer(
                COMPRESSION_FORMAT_XPRESS,
                &with_second_indicator,
                &mut out2,
                4096
            ),
            Err(CompressError::BadBuffer)
        );
    }

    #[test]
    fn decoders_survive_truncation_single_byte_corruption_and_prng_sweep() {
        let mut plain_rep = Vec::new();
        plain_rep.try_reserve_exact(512).unwrap();
        for i in 0..512usize {
            plain_rep.push(if i % 5 == 0 {
                (i as u8).wrapping_mul(31)
            } else {
                b"ABCDabcd01234567"[i & 15]
            });
        }
        let plain_samples: [&[u8]; 3] = [
            b"The quick brown fox jumps over the lazy dog. The quick brown fox!",
            &plain_rep,
            &[
                0xAA, 0xBB, 0xCC, 0xDD, 0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0xFF, 0x01, 0xFE,
            ],
        ];
        let formats = [
            COMPRESSION_FORMAT_LZNT1,
            COMPRESSION_FORMAT_XPRESS,
            COMPRESSION_FORMAT_XPRESS_HUFF,
        ];
        let mut fixtures: Vec<(u16, Vec<u8>, usize)> = Vec::new();
        for &fmt in &formats {
            for &plain in &plain_samples {
                let mut comp = vec![0u8; plain.len() * 2 + 512];
                if let Ok(outcome) = compress_buffer(fmt, plain, &mut comp, 4096) {
                    comp.truncate(outcome.written);
                    fixtures.push((fmt, comp, plain.len()));
                }
            }
        }
        assert!(
            fixtures.len() == formats.len() * plain_samples.len(),
            "all format fixtures must compress"
        );

        let mut out = vec![0u8; 1024];
        for (fmt, good, plain_len) in &fixtures {
            // 1. Every truncation length across several output capacities.
            for len in 0..=good.len() {
                for &cap in &[0usize, 1, 16, plain_len.saturating_sub(1), *plain_len, 1024] {
                    decompress_buffer(*fmt, &good[..len], &mut out[..cap], 4096).ok();
                    decompress_fragment(*fmt, &good[..len], &mut out[..cap], 0, 4096).ok();
                }
            }
            // 2. Every single-byte corruption (complement, zero, high-bit flip).
            let mut bad = good.clone();
            for i in 0..good.len() {
                let orig = good[i];
                for mutated in [orig ^ 0xFF, 0x00, orig ^ 0x80] {
                    bad[i] = mutated;
                    decompress_buffer(*fmt, &bad, &mut out[..*plain_len + 64], 4096).ok();
                    decompress_fragment(*fmt, &bad, &mut out[..*plain_len + 64], 0, 4096).ok();
                }
                bad[i] = orig;
            }
        }

        // 3. Seeded PRNG random & spliced-fixture sweep across all three decoders
        //    and both fragment/buffer entry points (plus tiny-buffer compression).
        let mut rng = 0x5EED_C0DE_1234_5678u64;
        let mut next = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut buf = Vec::new();
        buf.try_reserve_exact(512).unwrap();
        for iter in 0..12_000usize {
            let chunk = if (iter & 1) == 0 { 4096 } else { 512 };
            buf.clear();
            let fmt = if (iter & 1) == 0 {
                // Splice and mutate a valid fixture matched to its own format
                // across all three decoders (LZNT1, XPRESS-LZ, XPRESS-Huffman).
                let (fix_fmt, base, _) = &fixtures[(iter / 2) % fixtures.len()];
                let cut = (next() as usize) % (base.len() + 1);
                buf.extend_from_slice(&base[..cut]);
                let flips = 1 + ((next() as usize) % 4);
                for _ in 0..flips {
                    if !buf.is_empty() {
                        let idx = (next() as usize) % buf.len();
                        buf[idx] ^= (next() as u8) | 1;
                    }
                }
                *fix_fmt
            } else {
                let n = (next() as usize) % 320;
                for _ in 0..n {
                    buf.push(next() as u8);
                }
                formats[(iter / 2) % formats.len()]
            };
            let out_len = (next() as usize) % 513;
            let frag_off = (next() as u32) % 32;
            decompress_buffer(fmt, &buf, &mut out[..out_len], chunk).ok();
            decompress_fragment(fmt, &buf, &mut out[..out_len], frag_off, chunk).ok();
            if iter < 500 {
                compress_buffer(fmt, &buf, &mut out[..out_len], chunk).ok();
            }
        }
    }
}
