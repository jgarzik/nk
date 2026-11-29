//! Pure linear-hashing geometry for Windows `RTL_DYNAMIC_HASH_TABLE`.
//!
//! Bucket indices follow Litwin's linear hashing:
//! - Initial table size is a power of two (default [`DEFAULT_SIZE`] = 128),
//!   with `divisor_mask = size - 1` and `pivot = 0`.
//! - Expanding splits bucket `pivot` into `pivot` and `table_size`, then
//!   advances `pivot` (wrapping back to 0 and doubling `divisor_mask + 1`
//!   once `pivot == divisor_mask + 1`).
//! - Contracting reverses the last split, merging bucket `table_size - 1`
//!   back into the decremented `pivot`.
//!
//! Buckets are addressed in fixed-size chunks of [`CHUNK_SIZE`] (128) so
//! expanding or contracting never relocates existing `LIST_ENTRY` bucket
//! heads held in caller contexts or enumerators.

/// Default initial bucket count (`SECOND_LEVEL_DIR_SIZE` in Windows).
pub const DEFAULT_SIZE: u32 = 128;
/// Minimum bucket count below which contraction stops.
pub const MIN_SIZE: u32 = 128;
/// Maximum bucket count (`2^20` buckets = 8192 chunks of 128).
pub const MAX_SIZE: u32 = 1 << 20;
/// Buckets per second-level chunk (`2^7`).
pub const CHUNK_SHIFT: u32 = 7;
pub const CHUNK_SIZE: usize = 1 << CHUNK_SHIFT;
pub const CHUNK_MASK: usize = CHUNK_SIZE - 1;

/// Compute the initial `(table_size, divisor_mask, chunks)` for
/// `RtlCreateHashTableEx`, or `None` if `initial_size` is invalid.
///
/// `initial_size == 0` selects [`DEFAULT_SIZE`]. Any non-zero size must be
/// a power of two not exceeding [`MAX_SIZE`]; sizes smaller than
/// [`MIN_SIZE`] are accepted as-is (stored in one chunk) and will not
/// contract below their power-of-two size.
pub fn initial_layout(initial_size: u32) -> Option<(u32, u32, usize)> {
    let size = if initial_size == 0 {
        DEFAULT_SIZE
    } else {
        initial_size
    };
    if !size.is_power_of_two() || size > MAX_SIZE {
        return None;
    }
    let chunks = (size as usize).div_ceil(CHUNK_SIZE);
    Some((size, size - 1, chunks))
}

/// Bucket index for `signature` under linear-hashing state `(shift, divisor_mask, pivot)`.
pub fn bucket_index(signature: usize, shift: u32, divisor_mask: u32, pivot: u32) -> u32 {
    let shifted = (signature >> (shift & 63)) as u32;
    let index = shifted & divisor_mask;
    if index < pivot {
        shifted & ((divisor_mask << 1) | 1)
    } else {
        index
    }
}

/// `(chunk_index, slot_in_chunk)` for a linear bucket index.
pub fn chunk_coords(bucket: u32) -> (usize, usize) {
    let b = bucket as usize;
    (b >> CHUNK_SHIFT, b & CHUNK_MASK)
}

/// State transition for one `RtlExpandHashTable` step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpandStep {
    /// Existing bucket whose chain is split.
    pub old_bucket: u32,
    /// Newly activated bucket receiving migrated entries.
    pub new_bucket: u32,
    pub next_table_size: u32,
    pub next_pivot: u32,
    pub next_divisor_mask: u32,
    /// Required number of chunks after expansion.
    pub chunks_needed: usize,
}

/// Compute the next state for `RtlExpandHashTable`, or `None` if the table
/// is already at [`MAX_SIZE`].
pub fn expand_step(table_size: u32, pivot: u32, divisor_mask: u32) -> Option<ExpandStep> {
    if table_size >= MAX_SIZE {
        return None;
    }
    let old_bucket = pivot;
    let new_bucket = table_size;
    let next_table_size = table_size + 1;
    let mut next_pivot = pivot + 1;
    let mut next_divisor_mask = divisor_mask;
    if next_pivot == divisor_mask + 1 {
        next_pivot = 0;
        next_divisor_mask = (divisor_mask << 1) | 1;
    }
    let chunks_needed = (next_table_size as usize).div_ceil(CHUNK_SIZE);
    Some(ExpandStep {
        old_bucket,
        new_bucket,
        next_table_size,
        next_pivot,
        next_divisor_mask,
        chunks_needed,
    })
}

/// State transition for one `RtlContractHashTable` step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractStep {
    /// Bucket being retired whose entries merge into `dst_bucket`.
    pub src_bucket: u32,
    /// Bucket absorbing `src_bucket`'s entries.
    pub dst_bucket: u32,
    pub next_table_size: u32,
    pub next_pivot: u32,
    pub next_divisor_mask: u32,
    /// Chunks still needed after contraction.
    pub chunks_needed: usize,
}

/// Compute the next state for `RtlContractHashTable`, or `None` if the table
/// cannot contract further (`table_size <= MIN_SIZE`).
pub fn contract_step(table_size: u32, pivot: u32, divisor_mask: u32) -> Option<ContractStep> {
    if table_size <= MIN_SIZE {
        return None;
    }
    let (next_pivot, next_divisor_mask) = if pivot == 0 {
        let mask = divisor_mask >> 1;
        (mask, mask)
    } else {
        (pivot - 1, divisor_mask)
    };
    let next_table_size = table_size - 1;
    let chunks_needed = (next_table_size as usize).div_ceil(CHUNK_SIZE);
    Some(ContractStep {
        src_bucket: next_table_size,
        dst_bucket: next_pivot,
        next_table_size,
        next_pivot,
        next_divisor_mask,
        chunks_needed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_layout_validates_power_of_two() {
        assert_eq!(initial_layout(0), Some((128, 127, 1)));
        assert_eq!(initial_layout(128), Some((128, 127, 1)));
        assert_eq!(initial_layout(256), Some((256, 255, 2)));
        assert_eq!(initial_layout(16), Some((16, 15, 1)));
        assert_eq!(initial_layout(3), None);
        assert_eq!(initial_layout(MAX_SIZE + 1), None);
    }

    #[test]
    fn expand_and_contract_round_trip_every_signature() {
        let (mut size, mut mask, _) = initial_layout(0).unwrap();
        let mut pivot = 0u32;
        let shift = 3u32;
        let sigs: Vec<usize> = (1..=5000).map(|i| i * 0x9E37_79B9).collect();

        // Expand across two full doublings (128 -> 512).
        for step_no in 0..384 {
            let step = expand_step(size, pivot, mask).unwrap();
            assert_eq!(step.new_bucket, size);
            assert_eq!(step.old_bucket, pivot);
            for &sig in &sigs {
                let before = bucket_index(sig, shift, mask, pivot);
                let after = bucket_index(sig, shift, step.next_divisor_mask, step.next_pivot);
                assert!(after < step.next_table_size, "step {step_no}");
                if before == step.old_bucket {
                    assert!(after == step.old_bucket || after == step.new_bucket);
                } else {
                    assert_eq!(before, after, "non-split bucket moved at step {step_no}");
                }
            }
            size = step.next_table_size;
            pivot = step.next_pivot;
            mask = step.next_divisor_mask;
        }
        assert_eq!((size, pivot, mask), (512, 0, 511));

        // Contract all the way back to 128.
        while let Some(step) = contract_step(size, pivot, mask) {
            for &sig in &sigs {
                let before = bucket_index(sig, shift, mask, pivot);
                let after = bucket_index(sig, shift, step.next_divisor_mask, step.next_pivot);
                assert!(after < step.next_table_size);
                if before == step.src_bucket {
                    assert_eq!(after, step.dst_bucket);
                } else {
                    assert_eq!(before, after);
                }
            }
            size = step.next_table_size;
            pivot = step.next_pivot;
            mask = step.next_divisor_mask;
        }
        assert_eq!((size, pivot, mask), (128, 0, 127));
        assert_eq!(contract_step(size, pivot, mask), None);
    }

    #[test]
    fn chunk_coords_splits_by_128() {
        assert_eq!(chunk_coords(0), (0, 0));
        assert_eq!(chunk_coords(127), (0, 127));
        assert_eq!(chunk_coords(128), (1, 0));
        assert_eq!(chunk_coords(259), (2, 3));
    }
}
