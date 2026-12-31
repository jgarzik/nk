//! Clean-room WIM LZX (32 KiB window) chunk decompressor.
//!
//! Implements the LZX chunk format specified by Microsoft's public Windows
//! Imaging File Format (WIM) and LZX compression specifications:
//! - 16-bit little-endian bitstream read MSB-first.
//! - Three block types: Verbatim (1), Aligned-offset (2), Uncompressed (3).
//! - WIM block-size encoding: 1 bit (`1` => 32768 bytes, `0` => 16-bit length).
//! - Pre-tree (20 symbols, 4-bit lengths) + canonical Huffman decoding for
//!   main (496 symbols for 15-bit/32 KiB window), length (249 symbols), and
//!   aligned-offset (8 symbols) trees.
//! - Post-decompression E8 x86 CALL address inverse translation (`filesize = 12_000_000`).

const NUM_PRIMARY_LENGTHS: usize = 7;
const NUM_SECONDARY_LENGTHS: usize = 249;
const NUM_PRETREE_SYMS: usize = 20;
const NUM_ALIGNED_SYMS: usize = 8;
/// Position slots for a 32 KiB (`1 << 15`) LZX window.
const NUM_POS_SLOTS: usize = 30;
const NUM_MAIN_SYMS: usize = 256 + NUM_POS_SLOTS * 8;
const MIN_MATCH: usize = 2;
const E8_FILESIZE: i32 = 12_000_000;
const MAX_CODE_LEN: usize = 16;

/// Extra footer bits for each LZX position slot `0..30`.
const EXTRA_BITS: [u8; NUM_POS_SLOTS] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Base position offset for each LZX position slot `0..30`.
const POSITION_BASE: [u32; NUM_POS_SLOTS] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576,
];

/// Errors from LZX chunk decompression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzxError {
    /// Compressed chunk ended prematurely or exceeded output size.
    Truncated,
    /// Invalid block type, Huffman table, or match offset.
    Corrupt,
}

/// 16-bit little-endian word bitstream reader (MSB-first within each 16-bit word)
/// backed by a 64-bit shift buffer so multiple symbols decode between refills.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
    /// Synthetic zero bytes appended to `buf` past `data.len()`.
    eof_pad: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
            eof_pad: 0,
        }
    }

    #[inline]
    fn ensure(&mut self, n: u32) {
        if self.bits >= n {
            return;
        }
        while self.bits <= 48 {
            let word = if self.pos + 2 <= self.data.len() {
                let w = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
                self.pos += 2;
                u64::from(w)
            } else if self.pos < self.data.len() {
                let w = u64::from(self.data[self.pos]);
                self.pos += 1;
                self.eof_pad += 1;
                w
            } else {
                self.eof_pad += 2;
                0
            };
            self.buf |= word << (48 - self.bits);
            self.bits += 16;
            if self.bits >= n && self.pos + 2 > self.data.len() {
                break;
            }
        }
    }

    #[inline]
    fn peek(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.ensure(n);
        (self.buf >> (64 - n)) as u32
    }

    #[inline]
    fn real_bits(&self) -> u32 {
        self.bits.saturating_sub(self.eof_pad.saturating_mul(8))
    }

    #[inline]
    fn consume(&mut self, n: u32) {
        self.buf = self.buf.wrapping_shl(n);
        self.bits = self.bits.saturating_sub(n);
    }

    #[inline]
    fn try_consume(&mut self, n: u32) -> Result<(), LzxError> {
        if n > self.real_bits() {
            return Err(LzxError::Truncated);
        }
        self.buf = self.buf.wrapping_shl(n);
        self.bits -= n;
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, LzxError> {
        if n == 0 {
            return Ok(0);
        }
        if n <= 16 {
            let v = self.peek(n);
            self.try_consume(n)?;
            Ok(v)
        } else {
            let hi = self.read_bits(n - 16)?;
            let lo = self.read_bits(16)?;
            Ok((hi << 16) | lo)
        }
    }

    /// Align to the next 16-bit boundary for an uncompressed block, rewinding
    /// any prefetched whole 16-bit words back into the byte cursor.
    fn align_for_uncompressed(&mut self) -> Result<(), LzxError> {
        // Per MS-PATCH/LZX, discard the remainder of the current 16-bit word
        // (or a full 16-bit padding word if already on a 16-bit boundary).
        if self.bits == 0 {
            self.ensure(16);
        }
        let drop_bits = self.bits % 16;
        if drop_bits != 0 {
            self.consume(drop_bits);
        } else {
            self.consume(16);
        }
        // Rewind only real (non-EOF-padded) bytes remaining in `buf` back to `self.pos`.
        let rem_bytes = ((self.bits / 16) * 2) as usize;
        let pad_bytes = self.eof_pad as usize;
        if pad_bytes > rem_bytes {
            return Err(LzxError::Truncated);
        }
        let rewind_bytes = rem_bytes - pad_bytes;
        if rewind_bytes > self.pos {
            return Err(LzxError::Corrupt);
        }
        self.pos -= rewind_bytes;
        self.buf = 0;
        self.bits = 0;
        self.eof_pad = 0;
        Ok(())
    }

    fn read_u32_le_aligned(&mut self) -> Result<u32, LzxError> {
        if self.pos + 4 > self.data.len() {
            return Err(LzxError::Truncated);
        }
        let v = u32::from_le_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    fn read_raw_bytes(&mut self, dst: &mut [u8]) -> Result<(), LzxError> {
        if self.pos + dst.len() > self.data.len() {
            return Err(LzxError::Truncated);
        }
        dst.copy_from_slice(&self.data[self.pos..self.pos + dst.len()]);
        self.pos += dst.len();
        Ok(())
    }
}

/// Canonical Huffman decoder for LZX (code lengths 1..=16) with inline
/// fixed-capacity storage so chunk decompression performs zero heap allocations.
struct HuffTable<const MAX_SYMS: usize, const FAST_BITS: u32, const FAST_SIZE: usize> {
    /// First canonical code of each bit length `1..=16`.
    first_code: [u32; MAX_CODE_LEN + 1],
    /// Index into `symbols` for the first symbol of each bit length `1..=16`.
    first_sym: [u16; MAX_CODE_LEN + 1],
    /// Count of codes of each bit length `1..=16`.
    count: [u16; MAX_CODE_LEN + 1],
    /// Symbols sorted by `(code_len, symbol)`.
    symbols: [u16; MAX_SYMS],
    /// Fast lookup table for codes up to `FAST_BITS` bits: `(symbol << 5) | len`.
    fast: [u16; FAST_SIZE],
    /// Maximum non-zero code length in this table (0 if empty).
    max_len: u8,
}

const FAST_BITS_MAIN: u32 = 10;
const FAST_SIZE_MAIN: usize = 1 << FAST_BITS_MAIN;
const FAST_BITS_SMALL: u32 = 7;
const FAST_SIZE_SMALL: usize = 1 << FAST_BITS_SMALL;

type MainHuff = HuffTable<NUM_MAIN_SYMS, FAST_BITS_MAIN, FAST_SIZE_MAIN>;
type LenHuff = HuffTable<NUM_SECONDARY_LENGTHS, FAST_BITS_MAIN, FAST_SIZE_MAIN>;
type PreHuff = HuffTable<NUM_PRETREE_SYMS, FAST_BITS_SMALL, FAST_SIZE_SMALL>;
type AlignedHuff = HuffTable<NUM_ALIGNED_SYMS, FAST_BITS_SMALL, FAST_SIZE_SMALL>;

impl<const MAX_SYMS: usize, const FAST_BITS: u32, const FAST_SIZE: usize>
    HuffTable<MAX_SYMS, FAST_BITS, FAST_SIZE>
{
    const fn empty() -> Self {
        Self {
            first_code: [0; MAX_CODE_LEN + 1],
            first_sym: [0; MAX_CODE_LEN + 1],
            count: [0; MAX_CODE_LEN + 1],
            symbols: [0; MAX_SYMS],
            fast: [0; FAST_SIZE],
            max_len: 0,
        }
    }

    #[cfg(test)]
    fn build(lengths: &[u8]) -> Result<Self, LzxError> {
        let mut t = Self::empty();
        t.rebuild(lengths)?;
        Ok(t)
    }

    fn rebuild(&mut self, lengths: &[u8]) -> Result<(), LzxError> {
        self.count = [0u16; MAX_CODE_LEN + 1];
        self.max_len = 0;
        let mut total = 0usize;
        for &len in lengths {
            if usize::from(len) > MAX_CODE_LEN {
                return Err(LzxError::Corrupt);
            }
            if len > 0 {
                self.count[usize::from(len)] += 1;
                if len > self.max_len {
                    self.max_len = len;
                }
                total += 1;
            }
        }
        if total > MAX_SYMS {
            return Err(LzxError::Corrupt);
        }
        self.first_code = [0u32; MAX_CODE_LEN + 1];
        self.first_sym = [0u16; MAX_CODE_LEN + 1];
        self.fast.fill(0);

        if total == 0 {
            return Ok(());
        }

        // Verify Kraft inequality and assign canonical first codes.
        let mut code = 0u32;
        let mut sym_idx = 0u16;
        for bits in 1..=MAX_CODE_LEN {
            code <<= 1;
            self.first_code[bits] = code;
            self.first_sym[bits] = sym_idx;
            let c = u32::from(self.count[bits]);
            code = code.checked_add(c).ok_or(LzxError::Corrupt)?;
            if code > (1u32 << bits) {
                return Err(LzxError::Corrupt);
            }
            sym_idx = sym_idx
                .checked_add(self.count[bits])
                .ok_or(LzxError::Corrupt)?;
        }

        let mut next_sym = self.first_sym;
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let b = usize::from(len);
                let idx = usize::from(next_sym[b]);
                self.symbols[idx] = sym as u16;
                next_sym[b] += 1;
            }
        }

        // Populate fast lookup table for code lengths <= FAST_BITS.
        for bits in 1..=(FAST_BITS as usize).min(usize::from(self.max_len)) {
            let cnt = usize::from(self.count[bits]);
            let base_code = self.first_code[bits] as usize;
            let base_sym = usize::from(self.first_sym[bits]);
            let shift = (FAST_BITS as usize) - bits;
            let fill = 1usize << shift;
            for i in 0..cnt {
                let sym = self.symbols[base_sym + i];
                let entry = (sym << 5) | (bits as u16);
                let start = (base_code + i) << shift;
                self.fast[start..start + fill].fill(entry);
            }
        }

        Ok(())
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, LzxError> {
        if self.max_len == 0 {
            return Err(LzxError::Corrupt);
        }
        let peek_fast = br.peek(FAST_BITS) as usize;
        let entry = self.fast[peek_fast];
        if entry != 0 {
            let len = u32::from(entry & 0x1F);
            br.try_consume(len)?;
            return Ok(entry >> 5);
        }
        // Slow path for codes longer than FAST_BITS (up to 16 bits).
        let peek16 = br.peek(16);
        for bits in (FAST_BITS as usize + 1)..=usize::from(self.max_len) {
            let c = peek16 >> (16 - bits);
            let fc = self.first_code[bits];
            let cnt = u32::from(self.count[bits]);
            if c >= fc && c - fc < cnt {
                br.try_consume(bits as u32)?;
                let idx = usize::from(self.first_sym[bits]) + (c - fc) as usize;
                return Ok(self.symbols[idx]);
            }
        }
        Err(LzxError::Corrupt)
    }
}

fn read_lengths(
    br: &mut BitReader<'_>,
    pre: &mut PreHuff,
    lens: &mut [u8],
) -> Result<(), LzxError> {
    let mut pre_lens = [0u8; NUM_PRETREE_SYMS];
    for p in &mut pre_lens {
        *p = br.read_bits(4)? as u8;
    }
    pre.rebuild(&pre_lens)?;
    let mut i = 0usize;
    while i < lens.len() {
        let sym = pre.decode(br)?;
        match sym {
            0..=16 => {
                // Delta from previous length mod 17.
                let prev = i16::from(lens[i]);
                let mut val = prev - (sym as i16);
                if val < 0 {
                    val += 17;
                }
                lens[i] = val as u8;
                i += 1;
            }
            17 => {
                // Run of 4..19 zeros.
                let run = (br.read_bits(4)? as usize) + 4;
                if i + run > lens.len() {
                    return Err(LzxError::Corrupt);
                }
                for slot in &mut lens[i..i + run] {
                    *slot = 0;
                }
                i += run;
            }
            18 => {
                // Run of 20..51 zeros.
                let run = (br.read_bits(5)? as usize) + 20;
                if i + run > lens.len() {
                    return Err(LzxError::Corrupt);
                }
                for slot in &mut lens[i..i + run] {
                    *slot = 0;
                }
                i += run;
            }
            19 => {
                // Run of 4..5 identical delta-coded lengths.
                let run = (br.read_bits(1)? as usize) + 4;
                if i + run > lens.len() {
                    return Err(LzxError::Corrupt);
                }
                let next_sym = pre.decode(br)?;
                if next_sym > 16 {
                    return Err(LzxError::Corrupt);
                }
                let prev = i16::from(lens[i]);
                let mut val = prev - (next_sym as i16);
                if val < 0 {
                    val += 17;
                }
                for slot in &mut lens[i..i + run] {
                    *slot = val as u8;
                }
                i += run;
            }
            _ => return Err(LzxError::Corrupt),
        }
    }
    Ok(())
}

/// Undo LZX's E8 x86 CALL relative->absolute translation over a decompressed
/// WIM chunk (`filesize = 12_000_000`).
fn undo_e8(out: &mut [u8]) {
    if out.len() <= 10 {
        return;
    }
    let limit = out.len() - 10;
    let mut i = 0usize;
    while i < limit {
        if out[i] == 0xE8 {
            let abs_val = i32::from_le_bytes([out[i + 1], out[i + 2], out[i + 3], out[i + 4]]);
            let cur_pos = i as i32;
            if abs_val >= -cur_pos && abs_val < E8_FILESIZE {
                let rel_val = if abs_val >= 0 {
                    abs_val - cur_pos
                } else {
                    abs_val + E8_FILESIZE
                };
                out[i + 1..i + 5].copy_from_slice(&rel_val.to_le_bytes());
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

/// Decompress a single WIM LZX chunk (up to 32 KiB) into `out`.
///
/// `out.len()` must be the exact expected uncompressed chunk size (`<= 32768`).
pub fn decompress_chunk(src: &[u8], out: &mut [u8]) -> Result<(), LzxError> {
    if out.len() > 32768 {
        return Err(LzxError::Corrupt);
    }
    if out.is_empty() {
        return Ok(());
    }
    let mut br = BitReader::new(src);
    let mut r0 = 1u32;
    let mut r1 = 1u32;
    let mut r2 = 1u32;
    let mut main_lens = [0u8; NUM_MAIN_SYMS];
    let mut length_lens = [0u8; NUM_SECONDARY_LENGTHS];
    let mut pre_tree = PreHuff::empty();
    let mut aligned_tree = AlignedHuff::empty();
    let mut main_tree = MainHuff::empty();
    let mut len_tree = LenHuff::empty();

    let mut out_pos = 0usize;
    while out_pos < out.len() {
        let block_type = br.read_bits(3)?;
        let default_size = br.read_bits(1)?;
        let block_len = if default_size == 1 {
            32768usize
        } else {
            br.read_bits(16)? as usize
        };
        if block_len == 0 {
            return Err(LzxError::Corrupt);
        }
        let block_end = out_pos
            .checked_add(block_len)
            .ok_or(LzxError::Corrupt)?
            .min(out.len());

        match block_type {
            1 | 2 => {
                let has_aligned = block_type == 2;
                if has_aligned {
                    let mut aligned_lens = [0u8; NUM_ALIGNED_SYMS];
                    for l in &mut aligned_lens {
                        *l = br.read_bits(3)? as u8;
                    }
                    aligned_tree.rebuild(&aligned_lens)?;
                }

                read_lengths(&mut br, &mut pre_tree, &mut main_lens[..256])?;
                read_lengths(&mut br, &mut pre_tree, &mut main_lens[256..NUM_MAIN_SYMS])?;
                read_lengths(&mut br, &mut pre_tree, &mut length_lens)?;

                main_tree.rebuild(&main_lens)?;
                len_tree.rebuild(&length_lens)?;

                while out_pos < block_end {
                    let sym = usize::from(main_tree.decode(&mut br)?);
                    if sym < 256 {
                        out[out_pos] = sym as u8;
                        out_pos += 1;
                    } else {
                        let m = sym - 256;
                        let mut match_len = m & 7;
                        let pos_slot = m >> 3;
                        if pos_slot >= NUM_POS_SLOTS {
                            return Err(LzxError::Corrupt);
                        }
                        if match_len == NUM_PRIMARY_LENGTHS {
                            match_len += usize::from(len_tree.decode(&mut br)?);
                        }
                        match_len += MIN_MATCH;

                        let match_offset = match pos_slot {
                            0 => r0,
                            1 => {
                                core::mem::swap(&mut r0, &mut r1);
                                r0
                            }
                            2 => {
                                core::mem::swap(&mut r0, &mut r2);
                                r0
                            }
                            _ => {
                                let extra = u32::from(EXTRA_BITS[pos_slot]);
                                let footer = if has_aligned && extra >= 3 {
                                    let verbatim = br.read_bits(extra - 3)? << 3;
                                    let aligned = u32::from(aligned_tree.decode(&mut br)?);
                                    verbatim | aligned
                                } else {
                                    br.read_bits(extra)?
                                };
                                let off = POSITION_BASE[pos_slot] + footer - 2;
                                r2 = r1;
                                r1 = r0;
                                r0 = off;
                                off
                            }
                        };

                        let off = match_offset as usize;
                        if off == 0 || off > out_pos || out_pos + match_len > out.len() {
                            return Err(LzxError::Corrupt);
                        }
                        let src_start = out_pos - off;
                        if off >= match_len {
                            out.copy_within(src_start..src_start + match_len, out_pos);
                        } else if off == 1 {
                            let b = out[src_start];
                            out[out_pos..out_pos + match_len].fill(b);
                        } else {
                            for k in 0..match_len {
                                out[out_pos + k] = out[src_start + k];
                            }
                        }
                        out_pos += match_len;
                    }
                }
            }
            3 => {
                if default_size == 0 && out_pos + block_len > out.len() {
                    return Err(LzxError::Corrupt);
                }
                br.align_for_uncompressed()?;
                r0 = br.read_u32_le_aligned()?;
                r1 = br.read_u32_le_aligned()?;
                r2 = br.read_u32_le_aligned()?;
                if r0 == 0 || r1 == 0 || r2 == 0 {
                    return Err(LzxError::Corrupt);
                }
                let take = block_end - out_pos;
                br.read_raw_bytes(&mut out[out_pos..block_end])?;
                if take % 2 == 1 && br.pos < br.data.len() {
                    br.pos += 1;
                }
                out_pos += take;
            }
            _ => return Err(LzxError::Corrupt),
        }
    }

    undo_e8(out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn bitreader_hufftable_and_undo_e8_edge_cases() {
        // Odd-length byte stream exercises single trailing byte in `ensure`,
        // `peek(0)`, `read_bits(0)`, and `read_bits(>16)`.
        let mut br = BitReader::new(&[0xAB, 0xCD, 0xEF]);
        assert_eq!(br.peek(0), 0);
        assert_eq!(br.read_bits(0), Ok(0));
        // Word 0 LE = 0xCDAB, Word 1 (1 trailing byte) = 0x00EF.
        // Reading 20 bits yields hi 4 bits (0xC) << 16 | lo 16 bits (0xDAB0).
        let v20 = br.read_bits(20).unwrap();
        assert_eq!(v20, 0x000C_DAB0);

        // `align_for_uncompressed` at 16-bit boundary (consumes 16-bit pad word)
        // and on empty input (Truncated).
        let mut br_aligned = BitReader::new(&[0x00, 0x00, 0x11, 0x22, 0x33, 0x44]);
        assert_eq!(br_aligned.align_for_uncompressed(), Ok(()));
        assert_eq!(br_aligned.read_u32_le_aligned(), Ok(0x4433_2211));
        assert_eq!(br_aligned.read_u32_le_aligned(), Err(LzxError::Truncated));
        let mut br_empty = BitReader::new(&[]);
        assert_eq!(br_empty.align_for_uncompressed(), Err(LzxError::Truncated));

        // `HuffTable::build`: reject length > 16, Kraft overflow, and empty table decode.
        assert_eq!(MainHuff::build(&[17]).err(), Some(LzxError::Corrupt));
        assert_eq!(MainHuff::build(&[1, 1, 1]).err(), Some(LzxError::Corrupt));
        let empty = MainHuff::build(&[0, 0]).unwrap();
        let mut br_e = BitReader::new(&[0, 0]);
        assert_eq!(empty.decode(&mut br_e), Err(LzxError::Corrupt));

        // `HuffTable::decode` slow path (code length 11..=16) and unmapped code -> Corrupt.
        let mut lens = [0u8; 12];
        for (i, slot) in lens.iter_mut().enumerate().take(11) {
            *slot = (i + 1) as u8;
        }
        lens[11] = 11;
        let tbl = MainHuff::build(&lens).unwrap();
        // Code for sym 10 (len 11) is 0b111_1111_1110 (0xFFC0); sym 11 is 0b111_1111_1111 (0xFFE0).
        let mut br_slow = BitReader::new(&[0xC0, 0xFF]);
        assert_eq!(tbl.decode(&mut br_slow), Ok(10));
        // Incomplete table leaves 0b111_1111_1111 unmapped -> Corrupt.
        lens[11] = 0;
        let tbl_inc = MainHuff::build(&lens).unwrap();
        let mut br_bad = BitReader::new(&[0xFF, 0xFF]);
        assert_eq!(tbl_inc.decode(&mut br_bad), Err(LzxError::Corrupt));

        // `undo_e8`: short slice (<= 10) is a no-op; positive & negative offsets translate.
        let mut short = [0xE8u8; 10];
        undo_e8(&mut short);
        assert_eq!(short, [0xE8u8; 10]);

        let mut buf = vec![0x90u8; 24];
        // At i = 1: positive abs_val = 100 -> rel = 100 - 1 = 99.
        buf[1] = 0xE8;
        buf[2..6].copy_from_slice(&100i32.to_le_bytes());
        // At i = 6: negative abs_val = -2 (>= -6) -> rel = -2 + 12_000_000.
        buf[6] = 0xE8;
        buf[7..11].copy_from_slice(&(-2i32).to_le_bytes());
        undo_e8(&mut buf);
        assert_eq!(i32::from_le_bytes(buf[2..6].try_into().unwrap()), 99);
        assert_eq!(
            i32::from_le_bytes(buf[7..11].try_into().unwrap()),
            E8_FILESIZE - 2
        );

        // `decompress_chunk`: empty `out` succeeds immediately; odd-length uncompressed
        // block skips trailing alignment byte; truncated raw payload fails.
        assert_eq!(decompress_chunk(&[], &mut []), Ok(()));
        // Type=3 (011), default_size=0 (0), len=5 (0x0005) -> 0x6000, 0x5000 + R0/R1/R2 + 5 bytes + 1 pad byte
        let mut odd_blk = Vec::new();
        odd_blk.extend_from_slice(&0x6000u16.to_le_bytes());
        odd_blk.extend_from_slice(&0x5000u16.to_le_bytes());
        odd_blk.extend_from_slice(&1u32.to_le_bytes());
        odd_blk.extend_from_slice(&1u32.to_le_bytes());
        odd_blk.extend_from_slice(&1u32.to_le_bytes());
        odd_blk.extend_from_slice(b"HELLO\0");
        let mut odd_out = [0u8; 5];
        decompress_chunk(&odd_blk, &mut odd_out).unwrap();
        assert_eq!(&odd_out, b"HELLO");

        // Truncated raw bytes in uncompressed block -> Truncated.
        let mut trunc_out = [0u8; 5];
        assert_eq!(
            decompress_chunk(&odd_blk[..odd_blk.len() - 3], &mut trunc_out),
            Err(LzxError::Truncated)
        );
        // Uncompressed block claiming more bytes than `out.len()` -> Corrupt.
        let mut small_out = [0u8; 3];
        assert_eq!(
            decompress_chunk(&odd_blk, &mut small_out),
            Err(LzxError::Corrupt)
        );
    }

    struct BitWriter {
        out: Vec<u8>,
        cur: u16,
        bits: u32,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                out: Vec::new(),
                cur: 0,
                bits: 0,
            }
        }
        fn write(&mut self, val: u32, n: u32) {
            for i in (0..n).rev() {
                self.cur = (self.cur << 1) | (((val >> i) & 1) as u16);
                self.bits += 1;
                if self.bits == 16 {
                    self.out.extend_from_slice(&self.cur.to_le_bytes());
                    self.cur = 0;
                    self.bits = 0;
                }
            }
        }
        fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                self.cur <<= 16 - self.bits;
                self.out.extend_from_slice(&self.cur.to_le_bytes());
            }
            self.out
        }
    }

    /// Encode `lens` (values in `{0, 2}`) with pretree symbols:
    /// sym 0 (delta 0 -> len 0): len 2, code 0b00
    /// sym 15 (delta 15 -> len 2): len 2, code 0b01
    /// sym 19 (repeat 4..5): len 2, code 0b10
    /// sym 17 (zeros 4..19): len 3, code 0b110
    /// sym 18 (zeros 20..51): len 3, code 0b111
    fn write_lengths_0_or_2(bw: &mut BitWriter, lens: &[u8]) {
        let mut pre = [0u8; NUM_PRETREE_SYMS];
        pre[0] = 2;
        pre[15] = 2;
        pre[17] = 3;
        pre[18] = 3;
        pre[19] = 2;
        for &p in &pre {
            bw.write(u32::from(p), 4);
        }
        let mut i = 0;
        while i < lens.len() {
            if lens[i] == 0 {
                let mut run = 0;
                while i + run < lens.len() && lens[i + run] == 0 && run < 51 {
                    run += 1;
                }
                if run >= 20 {
                    bw.write(0b111, 3); // sym 18
                    bw.write((run - 20) as u32, 5);
                    i += run;
                } else if run >= 4 {
                    bw.write(0b110, 3); // sym 17
                    bw.write((run - 4) as u32, 4);
                    i += run;
                } else {
                    bw.write(0b00, 2); // sym 0
                    i += 1;
                }
            } else {
                assert_eq!(lens[i], 2);
                let mut run = 0;
                while i + run < lens.len() && lens[i + run] == 2 && run < 5 {
                    run += 1;
                }
                if run >= 4 {
                    bw.write(0b10, 2); // sym 19
                    bw.write((run - 4) as u32, 1);
                    bw.write(0b01, 2); // sym 15 -> len 2
                    i += run;
                } else {
                    bw.write(0b01, 2); // sym 15
                    i += 1;
                }
            }
        }
    }

    #[test]
    fn synthetic_verbatim_aligned_and_truncated_lzx_blocks() {
        let len_tbl = [0u8; NUM_SECONDARY_LENGTHS];

        // 1. Verbatim block (type 1) exercising RLE sym 19 (4 consecutive len-2
        //    literals 'A'..='D' -> codes 00, 01, 10, 11).
        let mut lit_main = [0u8; NUM_MAIN_SYMS];
        lit_main[65] = 2;
        lit_main[66] = 2;
        lit_main[67] = 2;
        lit_main[68] = 2;
        let mut bw_lit = BitWriter::new();
        bw_lit.write(1, 3); // block_type = 1 (verbatim)
        bw_lit.write(0, 1); // default_size = 0
        bw_lit.write(4, 16); // block_len = 4
        write_lengths_0_or_2(&mut bw_lit, &lit_main[..256]);
        write_lengths_0_or_2(&mut bw_lit, &lit_main[256..]);
        write_lengths_0_or_2(&mut bw_lit, &len_tbl);
        bw_lit.write(0b00, 2); // 'A'
        bw_lit.write(0b01, 2); // 'B'
        bw_lit.write(0b10, 2); // 'C'
        bw_lit.write(0b11, 2); // 'D'
        let lit_stream = bw_lit.finish();
        let mut lit_out = [0u8; 4];
        decompress_chunk(&lit_stream, &mut lit_out).unwrap();
        assert_eq!(&lit_out, b"ABCD");

        // 2. Verbatim block (type 1) with R0 repeat match and explicit offset:
        //    'A' (00), 'B' (01), sym 258 (R0=1, len 4 -> 10),
        //    sym 289 (pos_slot 4, base 4, extra 1, len 3 -> 11).
        let mut main = [0u8; NUM_MAIN_SYMS];
        main[65] = 2;
        main[66] = 2;
        main[258] = 2;
        main[289] = 2;
        let mut bw = BitWriter::new();
        bw.write(1, 3); // block_type = 1 (verbatim)
        bw.write(0, 1); // default_size = 0
        bw.write(9, 16); // block_len = 9
        write_lengths_0_or_2(&mut bw, &main[..256]);
        write_lengths_0_or_2(&mut bw, &main[256..]);
        write_lengths_0_or_2(&mut bw, &len_tbl);
        bw.write(0b00, 2); // 'A'
        bw.write(0b01, 2); // 'B'
        bw.write(0b10, 2); // R0(=1) x 4 -> "BBBB" (out="ABBBBB")
        bw.write(0b11, 2); // pos_slot 4 (base 4, extra 1), len 3
        bw.write(0b1, 1); // footer 1 -> off = 4 + 1 - 2 = 3 -> "BBB"
        let stream = bw.finish();
        let mut out = [0u8; 9];
        decompress_chunk(&stream, &mut out).unwrap();
        assert_eq!(&out, b"ABBBBBBBB");

        // Truncating the stream must fail with Truncated, never silently decode zeros.
        let mut bad_out = [0u8; 9];
        assert_eq!(
            decompress_chunk(&stream[..stream.len() - 2], &mut bad_out),
            Err(LzxError::Truncated)
        );

        // 3. Aligned-offset block (type 2) with 3-bit aligned table and
        //    pos_slot=8 (base 16, extra 3 -> aligned=3 bits):
        //    'A' (00), 'B' (01), sym 258 (R0 x 4 -> 10), sym 321 (pos_slot 8, len 3 -> 11).
        let mut main2 = [0u8; NUM_MAIN_SYMS];
        main2[65] = 2;
        main2[66] = 2;
        main2[258] = 2;
        main2[321] = 2;
        let mut bw2 = BitWriter::new();
        bw2.write(2, 3); // block_type = 2 (aligned-offset)
        bw2.write(0, 1); // default_size = 0
        bw2.write(21, 16); // block_len = 21
        for _ in 0..NUM_ALIGNED_SYMS {
            bw2.write(3, 3);
        }
        write_lengths_0_or_2(&mut bw2, &main2[..256]);
        write_lengths_0_or_2(&mut bw2, &main2[256..]);
        write_lengths_0_or_2(&mut bw2, &len_tbl);
        bw2.write(0b00, 2); // 'A' (pos 0)
        bw2.write(0b01, 2); // 'B' (pos 1)
        for _ in 0..4 {
            bw2.write(0b10, 2); // 4 x R0(1) x 4 = 16 'B's (pos 2..18)
        }
        // At out_pos = 18: pos_slot=8 (base 16, extra 3), aligned=4 -> off = 18 -> "ABB".
        bw2.write(0b11, 2);
        bw2.write(0b100, 3);
        let stream2 = bw2.finish();
        let mut out2 = [0u8; 21];
        decompress_chunk(&stream2, &mut out2).unwrap();
        assert_eq!(&out2[..2], b"AB");
        assert_eq!(&out2[2..18], &[b'B'; 16]);
        assert_eq!(&out2[18..21], b"ABB");
        let mut bad2 = [0u8; 21];
        assert_eq!(
            decompress_chunk(&stream2[..stream2.len() - 2], &mut bad2),
            Err(LzxError::Truncated)
        );
    }
}
