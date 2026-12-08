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
    """Extract `(variant_name, integer_value)` pairs from a Rust `pub` enum."""
    m = re.search(
        rf"pub(?:\([^)]*\))?\s+enum\s+{re.escape(enum_name)}\s*\{{(.*?)\n\}}",
        text,
        re.S,
    )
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
        text = (ROOT / "kernel/kcore/spinlock.rs").read_text(encoding="utf-8")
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
        text = (ROOT / "kernel/executive/pushlock.rs").read_text(encoding="utf-8")
        ranks = parse_enum_variants(text, "PassiveRank")
        self.assertGreaterEqual(len(ranks), 10)
        self.assertNotIn(
            "Unranked",
            [name for name, _ in ranks],
            "PassiveRank::Unranked must stay removed; every kernel PushLock must be ranked",
        )

        prev_val = 0
        for name, val in ranks:
            self.assertGreater(
                val,
                prev_val,
                f"PassiveRank variants must be strictly ascending and non-zero: {name}={val} after {prev_val}",
            )
            self.assertLessEqual(
                val,
                255,
                f"PassiveRank::{name} = {val} exceeds u8 passive rank",
            )
            prev_val = val

    def test_no_unranked_pushlocks_in_kernel(self) -> None:
        """Every kernel PushLock must use PushLock::ranked(PassiveRank::..., ...)."""
        pat = re.compile(r"\bPushLock::new\s*\(")
        offenders: list[str] = []
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                code = line.split("//", 1)[0]
                if pat.search(code):
                    offenders.append(f"{rel}:{lineno}: {code.strip()}")
        self.assertEqual(
            offenders,
            [],
            "Forbidden unranked PushLock::new(...) found:\n" + "\n".join(offenders),
        )

    def test_locking_doc_matches_rank_tables(self) -> None:
        spinlock_text = (ROOT / "kernel/kcore/spinlock.rs").read_text(encoding="utf-8")
        pushlock_text = (ROOT / "kernel/executive/pushlock.rs").read_text(encoding="utf-8")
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

        # Every SpinLock Rank variant must be documented in doc/LOCKING.md.
        for name, val in ranks:
            self.assertIn(
                f"{name}({val})",
                doc_text,
                f"doc/LOCKING.md missing Rank::{name}({val})",
            )

        # Every PassiveRank variant must be documented in doc/LOCKING.md.
        passive = parse_enum_variants(pushlock_text, "PassiveRank")
        for name, val in passive:
            self.assertIn(
                f"{name}({val})",
                doc_text,
                f"doc/LOCKING.md missing PassiveRank::{name}({val})",
            )

        # Ensure every `Name(N)` token in the Band 0–4 mermaid diagram matches a
        # real Rank or PassiveRank variant with the exact same numeric value.
        mermaid = re.search(r"```mermaid(.*?)```", doc_text, re.S)
        self.assertIsNotNone(mermaid, "doc/LOCKING.md missing mermaid diagram")
        known_ranks = dict(ranks)
        known_passive = dict(passive)
        stale: list[str] = []
        for m in re.finditer(r"\b([A-Z][A-Za-z0-9_]*)\((\d+)\)", mermaid.group(1)):
            name, num = m.group(1), int(m.group(2))
            if known_ranks.get(name) != num and known_passive.get(name) != num:
                stale.append(f"{name}({num})")
        self.assertEqual(
            stale,
            [],
            f"Stale or mismatched rank entries in doc/LOCKING.md diagram: {stale}",
        )

    def test_no_unranked_raw_passive_locks_in_kernel(self) -> None:
        """All kernel-internal passive locks must use PushLock, RankedMutex, or RankedGuardedMutex.

        Raw `KMUTANT`, `FAST_MUTEX`, `KGUARDED_MUTEX`, and `EX_PUSH_LOCK` storage
        inside non-selftest `kernel/` is restricted to the ranked wrapper
        definitions themselves (`kernel/executive/pushlock.rs`), driver-ABI opaque sync
        blocks (`kernel/fsrtl/notify.rs`), and unit-test slots (`kernel/kcore/mutex.rs`).
        """
        allowlisted_files = {
            "kernel/executive/pushlock.rs",
            "kernel/fsrtl/notify.rs",
            "kernel/kcore/mutex.rs",
        }
        raw_pat = re.compile(r"\b(KMUTANT|FAST_MUTEX|KGUARDED_MUTEX|EX_PUSH_LOCK)\b")
        non_storage_tokens = (
            "use ",
            "*mut ",
            "*const ",
            "cast::<",
            "size_of::<",
            "offset_of!(",
            "fn ",
            "lookup::<",
            "define_right!(",
            "impl TypedBody for ",
        )
        offenders: list[str] = []
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("kernel/selftest/") or rel in allowlisted_files:
                continue
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                code = line.split("//", 1)[0]
                if not raw_pat.search(code):
                    continue
                if any(tok in code for tok in non_storage_tokens):
                    continue
                offenders.append(f"{rel}:{lineno}: {code.strip()}")
        self.assertEqual(
            offenders,
            [],
            "Unranked raw passive lock storage found outside allowlist "
            "(use PushLock, RankedMutex, or RankedGuardedMutex):\n"
            + "\n".join(offenders),
        )

    def test_passive_rank_checks_are_unconditional(self) -> None:
        """Passive lock rank checks must run unconditionally in OS builds too (§9.6)."""
        pushlock = (ROOT / "kernel/executive/pushlock.rs").read_text(encoding="utf-8")
        self.assertNotRegex(
            pushlock,
            r"#\[cfg\([^\]]*(?:debug_assertions|selftest)[^\]]*\)\]\s*\n\s*(?:pub(?:\([^)]*\))?\s+)?(?:fn|struct|enum)\s+(?:PassiveRank|check_passive)",
            "PassiveRank checks in kernel/executive/pushlock.rs must not be cfg-gated",
        )
        thread_rs = (ROOT / "kernel/kcore/thread.rs").read_text(encoding="utf-8")
        self.assertNotRegex(
            thread_rs,
            r"#\[cfg\([^\]]*(?:debug_assertions|selftest)[^\]]*\)\]\s*\n\s*held_passive_ranks",
            "Thread::held_passive_ranks must be unconditional in OS release builds",
        )

    def test_same_rank_static_spinlocks_allowlisted(self) -> None:
        """Two static SpinLocks sharing an ordered Rank require an explicit allowlist entry (§9.2).

        `Rank::TableLeaf` is the designated Band 1 non-nesting leaf tier: orthogonal
        subsystem tables share `TableLeaf` specifically so they cannot nest with
        each other. Every other `Rank` is an ordered rank and must not be shared
        across distinct statics unless explicitly allowlisted.
        """
        allowlisted_ranks = {
            "TableLeaf": ("kcore", "permanent", "Band 1 non-nesting leaf tier (forbids leaf-to-leaf nesting)"),
            # Internal unit-test statics in kcore/{spinlock,irql}.rs
            "Console": ("kcore", "permanent", "irql.rs selftest ranked console helper"),
            "Pool": ("kcore", "permanent", "irql.rs selftest lock-order negative test"),
            "Pfn": ("kcore", "permanent", "irql.rs selftest lock-order negative test"),
            "DpcQueue": ("kcore", "permanent", "spinlock.rs selftest interrupt-flood inner lock"),
        }
        pat = re.compile(
            r"static\s+([A-Z0-9_]+)\s*:[^=]+=\s*(?:\[\s*const\s*\{\s*)?"
            r"(?:[a-z0-9_:]+::)?SpinLock::new\(\s*(?:[a-z0-9_:]+::)?Rank::([A-Za-z_]\w*)",
            re.S,
        )
        by_rank: dict[str, list[tuple[str, str]]] = {}
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("kernel/selftest/"):
                continue
            for m in pat.finditer(path.read_text(encoding="utf-8")):
                by_rank.setdefault(m.group(2), []).append((rel, m.group(1)))
        unexpected = {
            rank: entries
            for rank, entries in by_rank.items()
            if len(entries) > 1 and rank not in allowlisted_ranks
        }
        self.assertEqual(
            unexpected,
            {},
            f"Unexpected static SpinLocks sharing the same ordered Rank: {unexpected}",
        )

    def test_no_nomem_on_irq_mask_asm(self) -> None:
        """IRQ-masking inline asm must act as a compiler memory barrier (no `options(nomem)`)."""
        pat = re.compile(
            r'asm!\([^;]*?(?:daifset|daifclr|\bcli\b|\bsti\b)[^;]*?options\([^)]*\bnomem\b',
            re.S,
        )
        hits: list[str] = []
        for path in sorted((ROOT / "kernel/arch").rglob("*.rs")):
            text = path.read_text(encoding="utf-8")
            for m in pat.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                hits.append(f"{path.relative_to(ROOT).as_posix()}:{line}")
        self.assertEqual(
            hits,
            [],
            f"IRQ-masking asm must not use options(nomem) (compiler may reorder across mask): {hits}",
        )


if __name__ == "__main__":
    unittest.main()
