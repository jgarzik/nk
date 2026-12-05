#!/usr/bin/env python3
"""Host unit tests for `tools/unwind_audit.py`."""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import unwind_audit as ua


class UnwindAuditTests(unittest.TestCase):
    def test_state_for_picks_last_entry_at_or_below_pc(self):
        fi = {"ip2state": [(0x100, -1), (0x120, 0), (0x140, 1), (0x160, -1)]}
        self.assertEqual(ua.state_for(fi, 0x0F0), -1)
        self.assertEqual(ua.state_for(fi, 0x100), -1)
        self.assertEqual(ua.state_for(fi, 0x120), 0)
        self.assertEqual(ua.state_for(fi, 0x138), 0)
        self.assertEqual(ua.state_for(fi, 0x140), 1)
        self.assertEqual(ua.state_for(fi, 0x15F), 1)
        self.assertEqual(ua.state_for(fi, 0x160), -1)

    def test_normalize_symbol_strips_crate_hash(self):
        mangled = "_RNvNtNtCs4li8ZmIzc22_8nkkernel2po7thermal22PoDeleteThermalRequest"
        self.assertEqual(
            ua.normalize_symbol(mangled),
            "po::thermal::PoDeleteThermalRequest",
        )
        self.assertEqual(ua.normalize_symbol("nk_guarded_call"), "nk_guarded_call")

    def test_judge_allowlist_reports_unexpected_and_stale(self):
        found = {"a::foo", "b::bar"}
        allowed = {"b::bar", "c::stale"}
        unexpected, stale = ua.judge_allowlist(found, allowed)
        self.assertEqual(unexpected, ["a::foo"])
        self.assertEqual(stale, ["c::stale"])

    def test_allowlist_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "allow.toml"
            ua.write_allowlist(path, ["z::last", "a::first"])
            self.assertEqual(ua.load_allowlist(path), {"a::first", "z::last"})

    def test_wrapper_regex_excludes_outer_wrapper_but_not_run_closure(self):
        self.assertIsNotNone(ua.WRAPPER_RE.search("ke::seh::drop_on_unwind::Foo"))
        self.assertIsNotNone(ua.WRAPPER_RE.search("ke::seh::with_undo::Bar"))
        self.assertIsNotNone(ua.WRAPPER_RE.search("ke::seh::system_service::Baz"))
        self.assertIsNone(
            ua.WRAPPER_RE.search("ke::seh::drop_on_unwind::run::fsrtl::oplock::check")
        )
        self.assertIsNone(
            ua.WRAPPER_RE.search("ke::seh::drop_on_unwind::undo::ob::handle::DrainedEntries")
        )
        self.assertIsNone(
            ua.WRAPPER_RE.search("ke::seh::with_undo::run::io::driver")
        )
        self.assertIsNone(
            ua.WRAPPER_RE.search("ke::seh::system_service::run::svc")
        )


if __name__ == "__main__":
    unittest.main()
