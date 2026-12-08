//! Pure, total `RtlFormatMessage` template parser and expander.
//!
//! Expands Windows message-table templates (`%%` -> `%`, `%n` -> `\r\n`,
//! `%0` terminates output, `%1`..`%9` invokes caller insert lookup when inserts
//! are enabled) with zero heap allocation and compiler-enforced totality.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

/// Expand `template` (UTF-16 code units without trailing NUL), calling
/// `emit_insert(index_0_based, &mut emit)` for `%1`..`%9` when
/// `!ignore_inserts`, and forwarding every emitted UTF-16 code unit to `emit`.
///
/// Always appends a single trailing NUL (`0u16`).
pub fn format_message(
    template: &[u16],
    ignore_inserts: bool,
    mut emit_insert: impl FnMut(usize, &mut dyn FnMut(u16)),
    mut emit: impl FnMut(u16),
) {
    let mut i = 0usize;
    while let Some(&ch) = template.get(i) {
        if ch == u16::from(b'%')
            && let Some(next_idx) = i.checked_add(1)
            && let Some(&next) = template.get(next_idx)
        {
            if next == u16::from(b'%') {
                emit(u16::from(b'%'));
                i = i.saturating_add(2);
                continue;
            }
            if next == u16::from(b'n') {
                emit(u16::from(b'\r'));
                emit(u16::from(b'\n'));
                i = i.saturating_add(2);
                continue;
            }
            if next == u16::from(b'0') {
                break;
            }
            if !ignore_inserts && next >= u16::from(b'1') && next <= u16::from(b'9') {
                let idx = usize::from(next.saturating_sub(u16::from(b'1')));
                emit_insert(idx, &mut emit);
                i = i.saturating_add(2);
                continue;
            }
        }
        emit(ch);
        i = i.saturating_add(1);
    }
    emit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expand(tpl: &str, ignore: bool, inserts: &[&str]) -> String {
        let units: Vec<u16> = tpl.encode_utf16().collect();
        let mut out = Vec::new();
        format_message(
            &units,
            ignore,
            |idx, sink| {
                if let Some(s) = inserts.get(idx) {
                    s.encode_utf16().for_each(sink);
                }
            },
            |u| out.push(u),
        );
        assert_eq!(out.pop(), Some(0));
        String::from_utf16_lossy(&out)
    }

    #[test]
    fn basic_escapes_and_inserts() {
        assert_eq!(expand("hello %% %nworld", false, &[]), "hello % \r\nworld");
        assert_eq!(
            expand("a=%1 b=%2 tail%0ignored", false, &["foo", "bar"]),
            "a=foo b=bar tail"
        );
        assert_eq!(expand("keep %1 %2", true, &["foo", "bar"]), "keep %1 %2");
        assert_eq!(expand("trailing %", false, &[]), "trailing %");
    }

    #[test]
    fn totality_truncation_corruption_and_prng_splice_sweep() {
        let seeds: &[&str] = &[
            "Error %1 in %2: 100%% failed%nCode=%9%0hidden",
            "%1%2%3%4%5%6%7%8%9%%%n%",
        ];
        let inserts = ["one", "two", "three"];
        for seed in seeds {
            let units: Vec<u16> = seed.encode_utf16().collect();
            for len in 0..=units.len() {
                let mut count = 0usize;
                format_message(
                    &units[..len],
                    len % 2 == 0,
                    |idx, sink| {
                        if let Some(s) = inserts.get(idx) {
                            s.encode_utf16().for_each(sink);
                        }
                    },
                    |_| count += 1,
                );
                assert!(count >= 1);
            }
            let interesting = [
                0u16,
                u16::from(b'%'),
                u16::from(b'0'),
                u16::from(b'1'),
                u16::from(b'9'),
                u16::from(b'n'),
                0xFFFF,
            ];
            for pos in 0..units.len() {
                for &u in &interesting {
                    let mut mutated = units.clone();
                    mutated[pos] = u;
                    let mut last = 1u16;
                    format_message(
                        &mutated,
                        false,
                        |idx, sink| {
                            if let Some(s) = inserts.get(idx) {
                                s.encode_utf16().for_each(sink);
                            }
                        },
                        |c| last = c,
                    );
                    assert_eq!(last, 0);
                }
            }
        }
        let mut rng = 0x1234_5678_9ABC_DEF0_u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let alphabet: [u16; 16] = [
            0,
            u16::from(b'%'),
            u16::from(b'0'),
            u16::from(b'1'),
            u16::from(b'2'),
            u16::from(b'9'),
            u16::from(b'n'),
            u16::from(b'x'),
            u16::from(b' '),
            u16::from(b'!'),
            0x00FF,
            0x0100,
            0xD800,
            0xDFFF,
            0xFFFD,
            0xFFFF,
        ];
        for _ in 0..1024 {
            let n = (next_u64() as usize) % 64;
            let tpl: Vec<u16> = (0..n)
                .map(|_| alphabet[(next_u64() as usize) % alphabet.len()])
                .collect();
            let mut last = 1u16;
            format_message(
                &tpl,
                (next_u64() & 1) != 0,
                |idx, sink| {
                    if let Some(s) = inserts.get(idx) {
                        s.encode_utf16().for_each(sink);
                    }
                },
                |c| last = c,
            );
            assert_eq!(last, 0);
        }
    }
}
