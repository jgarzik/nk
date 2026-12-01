#!/usr/bin/env python3
"""Lock-hierarchy and documentation fitness checks for NK.

Run automatically by `make test` (`unittest discover -s tools -p 'test_*.py'`)
and directly via `python3 tools/test_locks.py`.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def parse_enum_variants(text: str, enum_name: str) -> list[tuple[str, int]]:
    """Extract `(variant_name, integer_value)` pairs from a Rust `pub enum`."""
    m = re.search(rf"pub\s+enum\s+{re.escape(enum_name)}\s*\{{(.*?)\n\}}", text, re.S)
    if not m:
        raise AssertionError(f"enum {enum_name} not found")
    body = m.group(1)
    variants: list[tuple[str, int]] = []
    for raw in body.splitlines():
        code = raw.split("//", 1)[0].strip()
        vm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*,?$", code)
        if vm:
            variants.append((vm.group(1), int(vm.group(2))))
    return variants


class LockHierarchyFitnessTests(unittest.TestCase):
    def test_spinlock_ranks_unique_ascending_and_banded(self) -> None:
        text = (ROOT / "kernel/ke/spinlock.rs").read_text(encoding="utf-8")
        ranks = parse_enum_variants(text, "Rank")
        self.assertGreater(len(ranks), 20, "expected full Rank enum")

        seen_values: dict[int, str] = {}
        prev_val = -1
        for name, val in ranks:
            self.assertNotIn(
                val,
                seen_values,
                f"duplicate Rank value {val}: {seen_values.get(val)} and {name}",
            )
            self.assertGreater(
                val,
                prev_val,
                f"Rank variants must be strictly ascending: {name}={val} after {prev_val}",
            )
            seen_values[val] = name
            prev_val = val
            in_band = (
                (10 <= val <= 99)
                or (100 <= val <= 199)
                or (200 <= val <= 236)
                or (237 <= val <= 255)
            )
            self.assertTrue(
                in_band,
                f"Rank::{name} = {val} falls outside documented rank bands",
            )

        # Verify Rank::level maps every Band 4 rank (>= 237) to irql::HIGH_LEVEL
        # and no lower-band rank to HIGH_LEVEL.
        m = re.search(
            r"const\s+fn\s+level\s*\(self\)\s*->\s*u8\s*\{(.*?)irql::HIGH_LEVEL",
            text,
            re.S,
        )
        self.assertIsNotNone(m, "Rank::level() HIGH_LEVEL arm not found")
        high_names = set(re.findall(r"Rank::([A-Za-z_][A-Za-z0-9_]*)", m.group(1)))
        expected_high = {name for name, val in ranks if val >= 237}
        self.assertEqual(
            high_names,
            expected_high,
            f"Rank::level HIGH_LEVEL set {high_names} must equal Band 4 (>= 237) {expected_high}",
        )

    def test_passive_ranks_unique_ascending_and_in_range(self) -> None:
        text = (ROOT / "kernel/ex/pushlock.rs").read_text(encoding="utf-8")
        ranks = parse_enum_variants(text, "PassiveRank")
        self.assertGreaterEqual(len(ranks), 2)
        self.assertEqual(ranks[0], ("Unranked", 0))

        prev_val = -1
        for name, val in ranks:
            self.assertGreater(
                val,
                prev_val,
                f"PassiveRank variants must be strictly ascending: {name}={val} after {prev_val}",
            )
            self.assertLessEqual(
                val,
                63,
                f"PassiveRank::{name} = {val} exceeds 64-bit held_passive_ranks mask",
            )
            prev_val = val

    def test_locking_doc_matches_rank_tables(self) -> None:
        spinlock_text = (ROOT / "kernel/ke/spinlock.rs").read_text(encoding="utf-8")
        pushlock_text = (ROOT / "kernel/ex/pushlock.rs").read_text(encoding="utf-8")
        doc_text = (ROOT / "doc/LOCKING.md").read_text(encoding="utf-8")

        ranks = parse_enum_variants(spinlock_text, "Rank")
        band1 = [(n, v) for n, v in ranks if 10 <= v <= 99]
        band1_min = band1[0][1]
        band1_max = band1[-1][1]
        self.assertIn(
            f"{band1_min}–{band1_max}",
            doc_text,
            f"doc/LOCKING.md diagram should list Band 1 range {band1_min}–{band1_max}",
        )
        self.assertIn(
            f"{band1_min}..={band1_max}",
            doc_text,
            f"doc/LOCKING.md invariants should list Band 1 range {band1_min}..={band1_max}",
        )
        self.assertNotIn(
            "TmCurrent",
            spinlock_text,
            "stale Rank::TmCurrent should stay removed",
        )
        self.assertNotIn(
            "TmCurrent",
            doc_text,
            "stale TmCurrent reference in doc/LOCKING.md",
        )

        # Every non-zero PassiveRank variant must be documented in doc/LOCKING.md.
        passive = parse_enum_variants(pushlock_text, "PassiveRank")
        for name, val in passive:
            if val == 0:
                continue
            self.assertIn(
                f"{name}({val})",
                doc_text,
                f"doc/LOCKING.md missing PassiveRank::{name}({val})",
            )


if __name__ == "__main__":
    unittest.main()
