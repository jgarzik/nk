//! Dynamic RAM-proportional budget for unavoidable buffered-I/O kernel bounce
//! buffers (`DO_BUFFERED_IO`, `METHOD_BUFFERED`, information queries).
//!
//! Replaces the earlier fixed 16 MiB / 32 MiB caps with limits scaled to
//! installed physical RAM while preserving a kernel safety reserve.

const MIB: u64 = 1024 * 1024;
const PAGE: u64 = 4096;

/// Floor for single-request and aggregate bounce-buffer budgets.
const MIN_AGGREGATE: u64 = 32 * MIB;
const MIN_SINGLE: u64 = 16 * MIB;
/// Ceiling for aggregate and single-request bounce-buffer budgets (bounded by
/// IRP `u32` transfer lengths).
const MAX_AGGREGATE: u64 = 2048 * MIB;
const MAX_SINGLE: u64 = 1024 * MIB;

/// Compute `(max_single_bytes, max_aggregate_bytes)` for a machine with
/// `total_ram_bytes` of conventional physical RAM.
///
/// Guarantees:
/// - Both limits are page-aligned (`4096`-byte multiples).
/// - `max_aggregate == 2 * max_single` (when `total_ram_bytes` is nonzero).
/// - Scales cleanly from small VMs (`>= 16 MiB` single / `32 MiB` aggregate)
///   up to `1 GiB` single / `2 GiB` aggregate on multi-GiB hosts.
pub const fn system_buffer_limits(total_ram_bytes: u64) -> (usize, usize) {
    let reserve = {
        let quarter = total_ram_bytes / 4;
        if quarter < 64 * MIB {
            quarter
        } else {
            64 * MIB
        }
    };
    let usable = total_ram_bytes.saturating_sub(reserve);
    let raw_agg = usable / 4;
    let clamped_agg = if raw_agg < MIN_AGGREGATE {
        MIN_AGGREGATE
    } else if raw_agg > MAX_AGGREGATE {
        MAX_AGGREGATE
    } else {
        raw_agg
    };
    // Align single down to 4 KiB and derive aggregate as exact 2x single so
    // two max-sized concurrent requests fit cleanly within the aggregate cap.
    let raw_single = clamped_agg / 2;
    let single = if raw_single < MIN_SINGLE {
        MIN_SINGLE
    } else if raw_single > MAX_SINGLE {
        MAX_SINGLE
    } else {
        raw_single & !(PAGE - 1)
    };
    let aggregate = single * 2;
    (single as usize, aggregate as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scales_with_installed_ram() {
        // Small VM (128 MiB): stays at floor 16 MiB / 32 MiB.
        assert_eq!(
            system_buffer_limits(128 * MIB),
            (16 * MIB as usize, 32 * MIB as usize)
        );
        // 512 MiB VM: usable = 448 MiB, agg = 112 MiB, single = 56 MiB (> 16 MiB).
        let (s512, a512) = system_buffer_limits(512 * MIB);
        assert!(s512 > 16 * MIB as usize);
        assert_eq!(a512, 2 * s512);
        assert_eq!(s512 % PAGE as usize, 0);

        // 4 GiB machine: usable = 4032 MiB, agg = 1008 MiB, single = 504 MiB.
        let (s4g, a4g) = system_buffer_limits(4096 * MIB);
        assert!(s4g > 256 * MIB as usize);
        assert_eq!(a4g, 2 * s4g);

        // 64 GiB machine: capped at 1 GiB single / 2 GiB aggregate.
        assert_eq!(
            system_buffer_limits(64 * 1024 * MIB),
            (1024 * MIB as usize, 2048 * MIB as usize)
        );
    }

    #[test]
    fn boundary_alignment_and_monotonicity() {
        // Zero and tiny RAM still clamp cleanly to the 16 MiB / 32 MiB floor.
        let floor = (16 * MIB as usize, 32 * MIB as usize);
        assert_eq!(system_buffer_limits(0), floor);
        assert_eq!(system_buffer_limits(PAGE), floor);

        // At 256 MiB, quarter == 64 MiB reserve knee: usable = 192 MiB,
        // agg = 48 MiB, single = 24 MiB.
        assert_eq!(
            system_buffer_limits(256 * MIB),
            (24 * MIB as usize, 48 * MIB as usize)
        );

        // Unaligned RAM sizes always produce page-aligned limits with agg == 2 * single.
        let (s_unaligned, a_unaligned) = system_buffer_limits(512 * MIB + 12_345);
        assert_eq!(s_unaligned % PAGE as usize, 0);
        assert_eq!(a_unaligned, 2 * s_unaligned);

        // Ceiling knee (8 GiB + 64 MiB) and u64::MAX stay capped without overflow.
        let ceiling = (1024 * MIB as usize, 2048 * MIB as usize);
        assert_eq!(system_buffer_limits((8192 + 64) * MIB), ceiling);
        assert_eq!(system_buffer_limits(u64::MAX), ceiling);

        // Budgets grow monotonically with installed RAM.
        let sizes = [
            0,
            64 * MIB,
            256 * MIB,
            512 * MIB,
            1024 * MIB,
            4096 * MIB,
            16 * 1024 * MIB,
        ];
        for pair in sizes.windows(2) {
            let (s0, a0) = system_buffer_limits(pair[0]);
            let (s1, a1) = system_buffer_limits(pair[1]);
            assert!(s0 <= s1 && a0 <= a1);
        }
    }
}
